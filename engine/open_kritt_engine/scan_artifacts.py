"""Durable, integrity-checked files owned by a scan rather than a job workspace."""

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .web_validators import redact_sensitive_text

MAX_ARTIFACT_BYTES = 25 * 1024 * 1024
MAX_ARCHIVED_FILES = 10_000
ARCHIVABLE_DIRS = {"recon", "evidence", "notes"}
TEXT_SUFFIXES = {".json", ".jsonl", ".txt", ".md", ".csv", ".xml", ".html", ".log", ".yaml", ".yml"}
SENSITIVE_JSON_KEYS = {
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "set_cookie",
    "credential",
    "credentials",
    "api_key",
    "apikey",
    "otp",
    "totp",
    "session",
    "session_id",
}


def scan_evidence_root(data_dir: str | Path, scan_id: int) -> Path:
    return Path(data_dir) / "scans" / str(int(scan_id)) / "evidence"


def write_json_scan_artifact(
    *,
    data_dir: str | Path,
    scan_id: int,
    artifact_type: str,
    relative_path: str,
    payload: dict[str, Any],
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    relative = Path(relative_path)
    if relative.is_absolute() or ".." in relative.parts or relative.suffix.lower() != ".json":
        raise ValueError("scan JSON artifact path must be a safe relative .json path")
    evidence_root = scan_evidence_root(data_dir, scan_id).resolve()
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence_root.parent.chmod(0o700)
    evidence_root.chmod(0o700)
    target = (evidence_root / relative).resolve()
    if not target.is_relative_to(evidence_root):
        raise ValueError("scan JSON artifact path escaped its evidence directory")
    safe_payload = _redact_json(payload)
    contents = json.dumps(safe_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    safe_contents = contents
    target.parent.mkdir(parents=True, exist_ok=True)
    target.parent.chmod(0o700)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(safe_contents)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    digest, size = _file_digest(target)
    return {
        "artifact_type": artifact_type,
        "relative_path": (Path("evidence") / relative).as_posix(),
        "sha256": digest,
        "size_bytes": size,
        "metadata": metadata or {},
    }


def archive_workspace_outputs(
    *,
    data_dir: str | Path,
    scan_id: int,
    source_workspace: str | Path,
    batch: str,
    include_recon: bool = True,
) -> list[dict[str, Any]]:
    """Copy recon, proof, and note outputs into scan-owned durable storage.

    The returned rows can be committed to scan_artifacts in the same database
    transaction as the result that made those files durable.
    """

    source_root = Path(source_workspace).resolve()
    evidence_root = scan_evidence_root(data_dir, scan_id).resolve()
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence_root.parent.chmod(0o700)
    evidence_root.chmod(0o700)
    batch_name = _safe_segment(batch)
    rows: list[dict[str, Any]] = []
    omitted_count = 0
    omitted_samples: list[dict[str, Any]] = []
    archived_files = 0
    directories = ARCHIVABLE_DIRS if include_recon else ARCHIVABLE_DIRS - {"recon"}
    for directory in sorted(directories):
        source_dir = source_root / directory
        if not source_dir.is_dir() or source_dir.is_symlink():
            continue
        for source in source_dir.rglob("*"):
            if source.is_symlink() or not source.is_file():
                continue
            resolved = source.resolve()
            if not resolved.is_relative_to(source_root):
                raise ValueError("workspace evidence path escaped its workspace")
            stat = source.stat()
            reason = None
            if stat.st_size > MAX_ARTIFACT_BYTES:
                reason = "artifact_exceeds_per_file_storage_limit"
            elif archived_files >= MAX_ARCHIVED_FILES:
                reason = "artifact_archive_batch_file_limit"
            if reason:
                omitted_count += 1
                if len(omitted_samples) < 100:
                    omitted_samples.append(
                        {
                            "source_path": source.relative_to(source_root).as_posix(),
                            "size_bytes": stat.st_size,
                            "reason": reason,
                        }
                    )
                continue
            artifact_type = {
                "recon": "recon",
                "evidence": "scope_log" if source.name == "scope.jsonl" else "proof",
                "notes": "notes",
            }[directory]
            destination_category = {
                "recon": "recon",
                "evidence": "scope-logs" if artifact_type == "scope_log" else "proof",
                "notes": "notes",
            }[directory]
            relative = Path(destination_category) / batch_name / source.relative_to(source_dir)
            target = evidence_root / relative
            _atomic_copy_redacted(source, target)
            digest, size = _file_digest(target)
            rows.append(
                {
                    "artifact_type": artifact_type,
                    "relative_path": (Path("evidence") / relative).as_posix(),
                    "sha256": digest,
                    "size_bytes": size,
                    "metadata": {
                        "source": directory,
                        "source_path": source.relative_to(source_root).as_posix(),
                        "batch": batch_name,
                    },
                }
            )
            archived_files += 1
    if omitted_count:
        manifest = write_json_scan_artifact(
            data_dir=data_dir,
            scan_id=scan_id,
            artifact_type="other",
            relative_path=f"archive-manifests/{batch_name}.json",
            payload={
                "schema_version": 1,
                "batch": batch_name,
                "omitted_count": omitted_count,
                "samples": omitted_samples,
                "samples_truncated": omitted_count > len(omitted_samples),
                "note": "Omitted source files remain in the retained workspace; this manifest records why they were not copied into scan evidence.",
            },
            metadata={"source": "workspace_archive", "batch": batch_name, "omitted_count": omitted_count},
        )
        rows.append(manifest)
    return rows


def archive_directory_outputs(
    *,
    data_dir: str | Path,
    scan_id: int,
    source_directory: str | Path,
    destination: str,
    artifact_type: str,
    batch: str,
) -> list[dict[str, Any]]:
    """Archive a legacy scan-owned directory while preserving its tree."""

    source_root = Path(source_directory).resolve()
    if not source_root.is_dir() or Path(source_directory).is_symlink():
        return []
    evidence_root = scan_evidence_root(data_dir, scan_id).resolve()
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence_root.parent.chmod(0o700)
    evidence_root.chmod(0o700)
    destination_name = _safe_segment(destination)
    batch_name = _safe_segment(batch)
    dest_root = evidence_root / destination_name / batch_name
    records: list[dict[str, Any]] = []
    omitted_count = 0
    omitted_samples: list[dict[str, Any]] = []
    archived_files = 0
    for source in source_root.rglob("*"):
        if source.is_symlink() or not source.is_file():
            continue
        if not source.resolve().is_relative_to(source_root):
            raise ValueError("legacy evidence path escaped its source directory")
        stat = source.stat()
        reason = None
        if stat.st_size > MAX_ARTIFACT_BYTES:
            reason = "artifact_exceeds_per_file_storage_limit"
        elif archived_files >= MAX_ARCHIVED_FILES:
            reason = "artifact_archive_batch_file_limit"
        if reason:
            omitted_count += 1
            if len(omitted_samples) < 100:
                omitted_samples.append(
                    {
                        "source_path": source.relative_to(source_root).as_posix(),
                        "size_bytes": stat.st_size,
                        "reason": reason,
                    }
                )
            continue
        target = dest_root / source.relative_to(source_root)
        _atomic_copy_redacted(source, target)
        digest, size = _file_digest(target)
        records.append(
            {
                "artifact_type": artifact_type,
                "relative_path": (Path("evidence") / target.relative_to(evidence_root)).as_posix(),
                "sha256": digest,
                "size_bytes": size,
                "metadata": {
                    "source": "legacy_directory",
                    "source_path": source.relative_to(source_root).as_posix(),
                    "batch": _safe_segment(batch),
                },
            }
        )
        archived_files += 1
    if omitted_count:
        manifest = write_json_scan_artifact(
            data_dir=data_dir,
            scan_id=scan_id,
            artifact_type=artifact_type,
            relative_path=(Path(destination_name) / batch_name / "archive-manifest.json").as_posix(),
            payload={
                "schema_version": 1,
                "source": "legacy_directory",
                "destination": destination_name,
                "batch": batch_name,
                "omitted_count": omitted_count,
                "samples": omitted_samples,
                "samples_truncated": omitted_count > len(omitted_samples),
                "note": "Omitted source files remain in the retained workspace; this manifest records why they were not copied into scan evidence.",
            },
            metadata={
                "source": "legacy_archive_manifest",
                "batch": batch_name,
                "omitted_count": omitted_count,
            },
        )
        records.append(manifest)
    return records


def describe_scan_artifact(
    *,
    data_dir: str | Path,
    scan_id: int,
    path: str | Path,
    artifact_type: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    evidence_root = scan_evidence_root(data_dir, scan_id).resolve()
    candidate = Path(path)
    if candidate.is_symlink():
        raise ValueError("scan artifact cannot be a symbolic link")
    artifact_path = candidate.resolve(strict=True)
    if not artifact_path.is_relative_to(evidence_root) or not artifact_path.is_file():
        raise ValueError("scan artifact is not inside its durable evidence directory")
    digest, size = _file_digest(artifact_path)
    return {
        "artifact_type": artifact_type,
        "relative_path": artifact_path.relative_to(evidence_root.parent).as_posix(),
        "sha256": digest,
        "size_bytes": size,
        "metadata": metadata or {},
    }


def verify_scan_artifacts(data_dir: str | Path, artifacts: list[dict[str, Any]]) -> list[str]:
    """Return missing or changed scan-relative evidence paths."""

    root = Path(data_dir).resolve()
    issues: list[str] = []
    for artifact in artifacts:
        relative = Path(str(artifact.get("relative_path") or ""))
        if relative.is_absolute() or ".." in relative.parts:
            issues.append(str(artifact.get("relative_path") or "<invalid path>"))
            continue
        candidate = root / "scans" / str(int(artifact.get("scan_id") or 0)) / relative
        scan_root = (root / "scans" / str(int(artifact.get("scan_id") or 0))).resolve()
        if any(part.is_symlink() for part in (candidate, *candidate.parents) if part.exists()):
            issues.append(relative.as_posix())
            continue
        path = candidate.resolve()
        if not path.is_relative_to(scan_root) or not path.is_file():
            issues.append(relative.as_posix())
            continue
        digest, size = _file_digest(path)
        if digest != artifact.get("sha256") or size != int(artifact.get("size_bytes") or 0):
            issues.append(relative.as_posix())
    return issues


def _atomic_copy_redacted(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target.parent.chmod(0o700)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as destination:
            if source.suffix.lower() in TEXT_SUFFIXES:
                contents = source.read_text(encoding="utf-8", errors="replace")
                safe = _redact_text_file(contents, source.suffix.lower())
                destination.write(safe.encode("utf-8"))
            else:
                with source.open("rb") as src:
                    shutil.copyfileobj(src, destination, length=1024 * 1024)
            destination.flush()
            os.fsync(destination.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _file_digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _redact_json(value: Any, key: str = "") -> Any:
    normalized = key.lower().replace("-", "_").replace(" ", "_")
    if normalized in SENSITIVE_JSON_KEYS or any(
        part in normalized for part in ("password", "secret", "token", "cookie", "credential", "api_key")
    ):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(child_key): _redact_json(child_value, str(child_key)) for child_key, child_value in value.items()}
    if isinstance(value, list):
        return [_redact_json(item, key) for item in value]
    if isinstance(value, str):
        return redact_sensitive_text(value, max_chars=len(value) + 1)
    return value


def _redact_text_file(contents: str, suffix: str) -> str:
    if suffix == ".json":
        try:
            value = json.loads(contents)
            safe = json.dumps(_redact_json(value), ensure_ascii=False, indent=2, sort_keys=True)
            return safe + ("\n" if contents.endswith("\n") else "")
        except json.JSONDecodeError:
            pass
    elif suffix == ".jsonl":
        lines = []
        try:
            for line in contents.splitlines():
                lines.append(json.dumps(_redact_json(json.loads(line)), ensure_ascii=False, separators=(",", ":")))
            return "\n".join(lines) + ("\n" if contents.endswith("\n") else "")
        except json.JSONDecodeError:
            pass
    return redact_sensitive_text(contents, max_chars=len(contents) + 1)


def _safe_segment(value: str) -> str:
    safe = "".join(char if char.isalnum() or char in "._-" else "_" for char in str(value))
    return safe.strip("._")[:120] or "capture"
