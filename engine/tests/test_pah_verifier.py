from types import SimpleNamespace

from open_kritt_engine import pah_verifier


def test_runtime_verifier_replays_claim_and_requires_runner_pass_marker(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Exploit.t.sol").write_text("contract Exploit {}", encoding="utf-8")
    output = SimpleNamespace(
        stdout="[PASS] testExploit()\nSuite result: ok. 1 passed; 0 failed",
        stderr="",
        returncode=0,
        files={},
    )
    monkeypatch.setattr(pah_verifier, "run_scan_verification_command", lambda *args, **kwargs: output)

    artifact = pah_verifier.verify_runtime_claim(
        data_dir=str(tmp_path),
        scan_id=1,
        workflow_id=2,
        step_id=3,
        metadata_id=4,
        vulnerability_id=5,
        row={"pah_final_state": "runtime_confirmed", "poc_command": "forge test --match-test testExploit"},
        repo_dir=str(repo),
        repo_commit="abc123",
        env={},
    )

    assert artifact is not None
    assert artifact["command"] == ["forge", "test", "--match-test", "testExploit"]
    assert artifact["assertion"]["decisive"] is True


def test_runtime_verifier_rejects_prose_only_pass_claim(monkeypatch, tmp_path):
    output = SimpleNamespace(stdout="The exploit should pass.", stderr="", returncode=0, files={})
    monkeypatch.setattr(pah_verifier, "run_scan_verification_command", lambda *args, **kwargs: output)

    artifact = pah_verifier.verify_runtime_claim(
        data_dir=str(tmp_path),
        scan_id=1,
        workflow_id=2,
        step_id=3,
        metadata_id=4,
        vulnerability_id=5,
        row={"pah_final_state": "runtime_confirmed", "poc_command": "forge test"},
        repo_dir=str(tmp_path),
        repo_commit="abc123",
        env={},
    )

    assert artifact is None
