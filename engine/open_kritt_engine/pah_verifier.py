import re
import shlex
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
    vulnerability_id: int,
    row: dict[str, Any],
    repo_dir: str,
    repo_commit: str,
    env: dict[str, str],
    timeout_seconds: int = 300,
) -> dict[str, Any] | None:
    if str(row.get("pah_final_state") or row.get("pah_current_state") or "") != "runtime_confirmed":
        return None
    command = str(row.get("poc_command") or "").strip()
    if not command:
        return None
    try:
        args = shlex.split(command, posix=True)
        output = run_scan_verification_command(
            command,
            repo_dir=repo_dir,
            env=env,
            timeout_seconds=timeout_seconds,
        )
    except (HarnessError, ValueError):
        return None
    executable = args[0].rsplit("/", 1)[-1].lower()
    combined = f"{output.stdout}\n{output.stderr}"
    patterns = PASS_PATTERNS.get(executable, ())
    if output.returncode != 0 or not any(pattern.search(combined) for pattern in patterns):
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
    return {
        **capture,
        "command": args,
        "replayCommand": command,
        "assertion": {
            "decisive": True,
            "description": "The isolated replay command exited successfully and emitted the test runner pass marker.",
        },
    }
