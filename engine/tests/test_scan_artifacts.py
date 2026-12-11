import hashlib
import json

from open_kritt_engine.artifact_cleanup import cleanup_deleted_scan_evidence
from open_kritt_engine.scan_artifacts import (
    archive_workspace_outputs,
    verify_scan_artifacts,
    write_json_scan_artifact,
)


def test_workspace_outputs_are_archived_with_hashes_and_sensitive_values_redacted(tmp_path):
    data_dir = tmp_path / "engine-data"
    workspace = tmp_path / "workspace"
    (workspace / "recon").mkdir(parents=True)
    (workspace / "evidence").mkdir()
    (workspace / "notes").mkdir()
    (workspace / "recon" / "hosts.txt").write_text("api.example.test\n", encoding="utf-8")
    (workspace / "evidence" / "scope.jsonl").write_text(
        '{"authorization":"Bearer super-secret-token"}\n', encoding="utf-8"
    )
    (workspace / "notes" / "review.md").write_text("next check: verify access control\n", encoding="utf-8")

    records = archive_workspace_outputs(
        data_dir=data_dir,
        scan_id=5,
        source_workspace=workspace,
        batch="task-10",
    )

    assert {record["artifact_type"] for record in records} == {"recon", "scope_log", "notes"}
    for record in records:
        path = data_dir / "scans" / "5" / record["relative_path"]
        assert path.is_file()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == record["sha256"]
    scope = next(record for record in records if record["artifact_type"] == "scope_log")
    saved_scope = (data_dir / "scans" / "5" / scope["relative_path"]).read_text(encoding="utf-8")
    assert "super-secret-token" not in saved_scope
    assert "[REDACTED]" in saved_scope
    assert verify_scan_artifacts(data_dir, [{**record, "scan_id": 5} for record in records]) == []


def test_resume_integrity_check_reports_missing_or_changed_artifacts(tmp_path):
    data_dir = tmp_path / "engine-data"
    workspace = tmp_path / "workspace"
    (workspace / "recon").mkdir(parents=True)
    (workspace / "recon" / "hosts.txt").write_text("api.example.test\n", encoding="utf-8")
    records = archive_workspace_outputs(
        data_dir=data_dir,
        scan_id=5,
        source_workspace=workspace,
        batch="recon-1",
    )
    record = {**records[0], "scan_id": 5}
    path = data_dir / "scans" / "5" / record["relative_path"]
    path.write_text("changed.example.test\n", encoding="utf-8")

    assert verify_scan_artifacts(data_dir, [record]) == [record["relative_path"]]
    path.unlink()
    assert verify_scan_artifacts(data_dir, [record]) == [record["relative_path"]]


def test_scan_evidence_cleanup_only_removes_explicitly_deleted_scans(tmp_path):
    scans = tmp_path / "scans"
    (scans / "5" / "evidence").mkdir(parents=True)
    (scans / "6" / "evidence").mkdir(parents=True)
    (scans / "5" / "evidence" / "proof.json").write_text("{}", encoding="utf-8")
    (scans / "6" / "evidence" / "proof.json").write_text("{}", encoding="utf-8")

    removed = cleanup_deleted_scan_evidence(str(tmp_path), existing_scan_ids={5})

    assert removed == 1
    assert (scans / "5" / "evidence" / "proof.json").is_file()
    assert not (scans / "6").exists()


def test_json_snapshot_is_private_redacted_and_hash_indexable(tmp_path):
    data_dir = tmp_path / "engine-data"
    record = write_json_scan_artifact(
        data_dir=data_dir,
        scan_id=8,
        artifact_type="recon",
        relative_path="recon/surface-latest.json",
        payload={"hosts": ["api.example.test"], "secret": "value-to-redact"},
        metadata={"source": "test"},
    )
    path = data_dir / "scans" / "8" / record["relative_path"]

    assert path.is_file()
    assert "value-to-redact" not in path.read_text(encoding="utf-8")
    assert json.loads(path.read_text(encoding="utf-8"))["secret"] == "[REDACTED]"
    assert verify_scan_artifacts(data_dir, [{**record, "scan_id": 8}]) == []
