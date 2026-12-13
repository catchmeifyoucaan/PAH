import re
import shlex
import subprocess
from typing import Any

from .harnesses import HarnessError, run_scan_verification_command
from .model_output_artifacts import record_execution_capture

PASS_PATTERNS = {
    "forge": (re.compile(r"\[PASS\]", re.IGNORECASE), re.compile(r"Suite result:\s*ok", re.IGNORECASE)),
    "cargo": (re.compile(r"test result:\s*ok", re.IGNORECASE),),
    "npm": (re.compile(r"\btests?\b.*\bpass(?:ed|ing)?\b", re.IGNORECASE),),
    "npx": (re.compile(r"\btests?\b.*\bpass(?:ed|ing)?\b", re.IGNORECASE),),
    "pnpm": (re.compile(r"\btests?\b.*\bpass(?:ed|ing)?\b", re.IGNORECASE),),
    "yarn": (re.compile(r"\btests?\b.*\bpass(?:ed|ing)?\b", re.IGNORECASE),),
}


def verify_runtime_claim(
    *,
    data_dir: str,
    scan_id: int,
    workflow_id: int,
    step_id: int,
    metadata_id: int,
    vulnerability_id: int | None,
    row: dict[str, Any],
    repo_dir: str,
    repo_commit: str,
    env: dict[str, str],
    timeout_seconds: int = 300,
    diagnostics: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    if diagnostics is None:
        diagnostics = {}
    diagnostics.update(outcome="inconclusive", reason="A matching independent replay has not been established.")
    assessment_v2 = row.get("assessment_version") == 2
    claimed_state = str(row.get("pah_final_state") or row.get("pah_current_state") or "")
    if claimed_state != "runtime_confirmed" and not (assessment_v2 and claimed_state == "rejected"):
        return None
    assertion = row.get("verification_assertion") or {}
    if assessment_v2:
        if not isinstance(assertion, dict):
            return None
        required = ("test_name", "control_test_name", "invariant", "source_revision")
        if any(not isinstance(assertion.get(key), str) or not assertion[key].strip() for key in required):
            return None
        if assertion["test_name"] == assertion["control_test_name"]:
            return None
        try:
            revision = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo_dir, capture_output=True, text=True, check=True
            ).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return None
        if revision != repo_commit or assertion["source_revision"] != repo_commit:
            return None
    command = str(row.get("poc_command") or "").strip()
    if not command:
        return None
    try:
        args = shlex.split(command, posix=True)
        if not args:
            return None
        output = run_scan_verification_command(
            command,
            repo_dir=repo_dir,
            env=env,
            timeout_seconds=timeout_seconds,
        )
    except (HarnessError, ValueError) as exc:
        diagnostics.update(
            outcome="execution_failed", reason=f"Independent replay failed ({getattr(exc, 'code', 'invalid_command')})."
        )
        return None
    executable = args[0].rsplit("/", 1)[-1].lower()
    combined = f"{output.stdout}\n{output.stderr}"
    patterns = PASS_PATTERNS.get(executable, ())
    if output.returncode != 0:
        diagnostics.update(
            outcome="execution_failed", reason=f"Independent replay exited with code {output.returncode}."
        )
        record_execution_capture(
            data_dir,
            scan_id=scan_id,
            workflow_id=workflow_id,
            step_id=step_id,
            metadata_id=metadata_id,
            vulnerability_id=vulnerability_id,
            output=output,
            repo_dir=repo_dir,
            repo_commit=repo_commit,
            kind="runtime_verification_failed",
            payload=row,
        )
        return None
    if not assessment_v2 and not any(pattern.search(combined) for pattern in patterns):
        return None
    if assessment_v2:
        # Bind both the hypothesis test and its control to fresh runner output.
        for name in (assertion["test_name"], assertion["control_test_name"]):
            escaped = re.escape(name)
            success = (
                re.search(r"(?m)^\s*\[PASS\]\s+" + escaped + r"(?:\s|$|\()", combined)
                or re.search(r"(?m)^test\s+" + escaped + r"\s+\.\.\.\s+ok\s*$", combined)
                or re.search(r"(?m)^ok\s+\d+\s+-\s+" + escaped + r"\s*$", combined)
            )
            if not success:
                return None
    capture = record_execution_capture(
        data_dir,
        scan_id=scan_id,
        workflow_id=workflow_id,
        step_id=step_id,
        metadata_id=metadata_id,
        vulnerability_id=vulnerability_id,
        output=output,
        repo_dir=repo_dir,
        repo_commit=repo_commit,
        kind="runtime_verification",
        payload=row,
    )
    if capture is None:
        return None
    diagnostics.update(
        outcome="contradicted" if claimed_state == "rejected" else "supported",
        reason="Independent replay passed the named finding assertion and control."
        if assessment_v2
        else "Independent replay passed.",
    )
    return {
        **capture,
        "command": args,
        "replayCommand": command,
        "assertion": {
            "decisive": True,
            "description": (
                assertion["invariant"]
                if assessment_v2
                else "The isolated replay command exited successfully and emitted the test runner pass marker."
            ),
            **(
                {
                    "test_name": assertion["test_name"],
                    "control_test_name": assertion["control_test_name"],
                    "source_revision": repo_commit,
                }
                if assessment_v2
                else {}
            ),
        },
    }
