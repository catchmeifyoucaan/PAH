import json
from pathlib import Path
from types import SimpleNamespace

from open_kritt_engine.model_output_artifacts import record_execution_capture


def test_execution_capture_is_tamper_evident_and_preserves_provenance(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Exploit.t.sol").write_text("contract Exploit {}", encoding="utf-8")
    output = SimpleNamespace(stdout="pass", stderr="", returncode=0, files={"answer.json": "{}"})

    capture = record_execution_capture(
        str(tmp_path),
        scan_id=7,
        workflow_id=8,
        step_id=9,
        metadata_id=10,
        output=output,
        repo_dir=str(repo),
        repo_commit="abc123",
        kind="step",
        payload={"pah_final_state": "runtime_confirmed"},
    )

    assert capture is not None
    assert capture["status"] == "captured"
    assert capture["repo_commit"] == "abc123"
    assert capture["harness_returncode"] == 0
    assert len(capture["stdout_sha256"]) == 64
    assert len(capture["manifest_sha256"]) == 64
    metadata = json.loads((Path(capture["path"]) / "metadata.json").read_text(encoding="utf-8"))
    assert metadata["metadata_id"] == 10
