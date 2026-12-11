import threading
from pathlib import Path
from types import SimpleNamespace

from open_kritt_engine.worker import Worker
from open_kritt_engine.workspace import prepare_target_workspace


class _Connection:
    def __init__(self, database):
        self.database = database

    def __enter__(self):
        return self.database

    def __exit__(self, *_args):
        return False


class _ReconDatabase:
    def __init__(self):
        self.campaign = {"id": 41, "state": "running", "phase": "map", "target_profile": {}}
        self.targets = []
        self.endpoints = []
        self.reconciled_tasks = []
        self.task_results = []
        self.task_counts = {"pending": 0}

    def lock_web_campaign(self, _conn, _scan_id):
        return self.campaign

    def connect(self):
        return _Connection(self)

    def commit(self):
        return None

    def execute(self, *_args):
        return SimpleNamespace(fetchall=lambda: list(self.task_results))

    def load_scan(self, _conn, scan_id):
        return {"id": scan_id, "status": "running"}

    def ensure_web_campaign(self, _conn, _scan_id):
        return dict(self.campaign)

    def latest_metadata_id(self, _conn, _scan_id):
        return None

    def update_metadata(self, *_args, **_kwargs):
        return None

    def update_web_campaign(self, _conn, _scan_id, **fields):
        self.campaign.update(fields)

    def load_web_surface(self, _conn, _scan_id):
        return {
            "targets": list(self.targets),
            "endpoints": list(self.endpoints)
            or [{"id": 3, "target_id": 1, "host": "app.example.test", "url": "https://app.example.test/"}],
            "scope_policy": {
                "default_state": "blocked",
                "hosts": [{"value": "app.example.test", "state": "attackable"}],
            },
            "target_profile": dict(self.campaign.get("target_profile") or {}),
        }

    def upsert_web_surface(self, _conn, *, scan_id, targets, endpoints):
        for target in targets:
            value = target.get("value")
            if value and not any(row.get("value") == value for row in self.targets):
                self.targets.append({**target, "id": 1})
        for endpoint in endpoints:
            key = (endpoint.get("method"), endpoint.get("url"))
            if not any((row.get("method"), row.get("url")) == key for row in self.endpoints):
                self.endpoints.append({**endpoint, "id": 3, "target_id": 1})
        return {"targets": len(self.targets), "endpoints": len(self.endpoints)}

    def reconcile_web_tasks(self, _conn, *, scan_id, campaign_id, tasks):
        known = {
            (row.get("endpoint_id"), row.get("vuln_class"), row.get("auth_profile")) for row in self.reconciled_tasks
        }
        added = 0
        for task in tasks:
            key = (task.get("endpoint_id"), task.get("vuln_class"), task.get("auth_profile"))
            if key not in known:
                self.reconciled_tasks.append(task)
                known.add(key)
                added += 1
        return added

    def web_task_counts(self, _conn, _scan_id):
        if self.task_counts != {"pending": 0}:
            return dict(self.task_counts)
        return {"pending": len(self.reconciled_tasks)}

    def upsert_scan_artifacts(self, _conn, _scan_id, _artifacts):
        return None


def _worker(tmp_path):
    worker = Worker.__new__(Worker)
    worker.config = SimpleNamespace(data_dir=str(tmp_path))
    worker.db = _ReconDatabase()
    worker.workspace_setup_slots = threading.BoundedSemaphore(1)
    worker._web_recon_locks_guard = threading.Lock()
    worker._web_recon_locks = {}
    worker._web_recon_threads_guard = threading.Lock()
    worker._web_recon_threads = {}
    return worker


def test_target_recon_workspace_does_not_require_workflow_metadata(tmp_path):
    workspace_root = tmp_path / "temporary-recon-workspace"
    prepared = prepare_target_workspace(
        data_dir=str(tmp_path),
        metadata_id=None,
        root_override=workspace_root,
        scan={
            "id": 42,
            "target_kind": "domain",
            "repo_full": "*.example.test",
            "target_spec": {"kind": "domain", "entries": ["*.example.test"], "start_urls": []},
            "scope_policy": {"default_state": "blocked", "hosts": [{"value": "*.example.test", "state": "attackable"}]},
        },
        harness_name="codex",
        model_provider="openrouter",
    )

    root = Path(prepared.workspace.root_dir)
    assert root == workspace_root
    assert (root / "workspace" / "TARGET.json").is_file()
    assert (root / "workspace" / "recon").is_dir()


def test_background_recon_persists_run_state_and_clears_thread_entry(tmp_path, monkeypatch):
    worker = _worker(tmp_path)
    prepared_calls = []
    monkeypatch.setattr(
        "open_kritt_engine.worker.prepare_target_workspace",
        lambda **kwargs: prepared_calls.append(kwargs) or SimpleNamespace(repo_dir=tmp_path / "workspace"),
    )
    monkeypatch.setattr(worker, "_load_web_auth_profiles", lambda _scan_id: [])
    monkeypatch.setattr(worker, "_run_web_recon", lambda *_args, **_kwargs: True)

    started = worker._start_web_recon_async(
        scan={"id": 12, "harness": "codex", "model_provider": "codex"},
        metadata_id=None,
        harness=object(),
        policy={"hosts": []},
        skills=[],
        force=False,
    )
    assert started
    thread = worker._web_recon_threads[12]
    thread.join(timeout=5)

    assert not thread.is_alive()
    assert 12 not in worker._web_recon_threads
    assert prepared_calls[0]["metadata_id"] is None
    assert prepared_calls[0]["root_override"]
    recon_run = worker.db.campaign["target_profile"]["recon_run"]
    assert recon_run["state"] == "complete"
    assert recon_run["attempts"] == 1
    assert recon_run["completed_at"]
    assert worker.db.campaign["phase"] == "map"


def test_campaign_profile_merge_keeps_latest_recon_and_new_auth_gaps(tmp_path):
    worker = _worker(tmp_path)
    worker.db.campaign["target_profile"] = {
        "recon_run": {"state": "running", "attempts": 2},
        "recon_timeline": [{"stage": "route_crawl", "state": "observed", "routes": 7}],
        "phase_outcomes": {"route_crawl": {"state": "complete"}},
        "coverage_gaps": ["reachability:partial"],
    }

    merged = worker._merge_live_recon_fields(
        worker.db,
        12,
        {
            "recon_run": {"state": "failed"},
            "recon_timeline": [],
            "phase_outcomes": {},
            "coverage_gaps": ["auth:login_not_found"],
            "mailbox_preflight_complete": True,
        },
    )

    assert merged["recon_run"]["state"] == "running"
    assert merged["recon_timeline"][0]["routes"] == 7
    assert merged["phase_outcomes"]["route_crawl"]["state"] == "complete"
    assert merged["coverage_gaps"] == ["reachability:partial", "auth:login_not_found"]
    assert merged["mailbox_preflight_complete"] is True


def test_recon_persists_routes_and_campaign_tasks_before_final_result(tmp_path, monkeypatch):
    worker = _worker(tmp_path)
    worker._web_recon_locks_guard = threading.Lock()
    worker._web_recon_locks = {}
    prepared = SimpleNamespace(repo_dir=tmp_path / "workspace", workspace=SimpleNamespace(env={}))
    proxy = SimpleNamespace(
        policy={
            "default_state": "blocked",
            "hosts": [{"value": "app.example.test", "state": "attackable"}],
        },
        allow_auth_origin=lambda _url: False,
        port=8080,
        policy_path=None,
        log_path=None,
        log=SimpleNamespace(path=None),
        stop=lambda: None,
    )
    endpoint = {
        "id": 3,
        "target_id": 1,
        "host": "app.example.test",
        "method": "GET",
        "url": "https://app.example.test/account",
        "path": "/account",
        "params": [],
        "body_params": [],
        "source": "crawl",
        "auth_profiles": [],
    }
    target = {"id": 1, "value": "app.example.test", "state": "attackable", "source": "scope"}
    javascript_asset = {
        "url": "https://app.example.test/assets/app.js",
        "host": "app.example.test",
        "asset_kind": "javascript",
        "analysis_version": 2,
        "state": "complete",
        "sha256": "a" * 64,
        "route_references": ["https://app.example.test/api/account"],
    }

    def fake_run_recon(**kwargs):
        kwargs["phase_callback"](
            "subdomain_enumeration",
            {
                "state": "partial",
                "sources": {
                    "subfinder": {
                        "state": "partial",
                        "exit_code": 1,
                        "duration_ms": 1250,
                        "output_file_lines": 0,
                        "stdout_lines": 2,
                        "parsed_hosts": 1,
                        "accepted_in_scope_hosts": 1,
                        "attempts": [{"attempt": 1}, {"attempt": 2}],
                        "command": ["subfinder", "-d", "example.test"],
                        "reason": "Authorization: Bearer sensitive-canary",
                    }
                },
            },
        )
        kwargs["phase_callback"]("route_crawl", {"state": "running"})
        kwargs["phase_callback"](
            "javascript_analysis",
            {"state": "running", "scripts": 1, "route_references": 1, "javascript_asset": javascript_asset},
        )
        kwargs["surface_callback"]("route_crawl", [target], [endpoint])
        kwargs["phase_callback"]("route_crawl", {"state": "complete", "routes": 1})
        return SimpleNamespace(
            target_profile={
                "phase_outcomes": {
                    "route_crawl": {"state": "complete"},
                    "javascript_analysis": {"state": "complete", "scripts": 1, "route_references": 1},
                },
                "javascript_assets": [javascript_asset],
                "javascript_analysis_version": 2,
                "coverage_gaps": [],
            },
            targets=[target],
            endpoints=[endpoint],
            executed=["katana"],
            skipped=[],
            errors=[],
            as_dict=lambda: {},
        )

    monkeypatch.setattr(worker, "_start_scope_proxy", lambda _scan, _prepared: proxy)
    monkeypatch.setattr(worker, "_archive_web_workspace_outputs", lambda *_args, **_kwargs: True)
    monkeypatch.setattr("open_kritt_engine.worker.run_recon", fake_run_recon)
    monkeypatch.setattr(
        "open_kritt_engine.worker.write_json_scan_artifact",
        lambda **_kwargs: {"id": 1, "relative_path": "recon/surface-latest.json"},
    )

    completed = worker._run_web_recon_locked(
        {"id": 12, "target_kind": "web_app", "target_spec": {}, "harness": "codex"},
        prepared,
        policy=proxy.policy,
        auth_profiles=[],
    )

    assert completed
    assert any(row["url"] == endpoint["url"] for row in worker.db.endpoints)
    assert worker.db.reconciled_tasks
    assert worker.db.campaign["target_profile"]["recon_timeline"]
    assert any(row["stage"] == "route_crawl" for row in worker.db.campaign["target_profile"]["recon_timeline"])
    assert worker.db.campaign["target_profile"]["javascript_assets"] == [javascript_asset]
    js_timeline = next(
        row for row in worker.db.campaign["target_profile"]["recon_timeline"] if row["stage"] == "javascript_analysis"
    )
    assert js_timeline["scripts"] == 1
    assert js_timeline["route_references"] == 1
    planning_timeline = next(
        row for row in worker.db.campaign["target_profile"]["recon_timeline"] if row["stage"] == "campaign_planning"
    )
    assert planning_timeline["state"] == "complete"
    assert planning_timeline["routes"] == 1
    assert planning_timeline["tasks"] == len(worker.db.reconciled_tasks)
    subdomain_timeline = next(
        row for row in worker.db.campaign["target_profile"]["recon_timeline"] if row["stage"] == "subdomain_enumeration"
    )
    assert subdomain_timeline["sources"]["subfinder"]["attempts"] == 2
    assert subdomain_timeline["sources"]["subfinder"]["accepted_in_scope_hosts"] == 1
    assert "sensitive-canary" not in subdomain_timeline["sources"]["subfinder"]["reason"]
    assert "command" not in subdomain_timeline["sources"]["subfinder"]


def test_evidence_timeline_records_task_route_and_finding_outcomes(tmp_path):
    worker = _worker(tmp_path)
    worker.db.task_results = [
        {
            "result": {
                "finding_validations": ["confirmed", "signal"],
                "rejected_finding_candidates": 1,
                "route_outcomes": [
                    {"status": "reviewed_no_lead"},
                    {"status": "candidate"},
                    {"status": "not_tested"},
                    {"status": "blocked"},
                ],
            }
        }
    ]
    worker.db.task_counts = {
        "pending": 2,
        "running": 1,
        "done": 3,
        "no_signal": 4,
        "failed": 1,
        "blocked_by_scope": 1,
        "blocked_by_policy": 2,
        "skipped": 1,
    }
    worker._update_web_evidence_timeline(41, "observed")

    entry = next(
        row for row in worker.db.campaign["target_profile"]["recon_timeline"] if row["stage"] == "evidence_validation"
    )
    assert entry["state"] == "observed"
    assert entry["tasks"] == 15
    assert entry["completed_checks"] == 7
    assert entry["confirmed_findings"] == 1
    assert entry["unverified_candidates"] == 2
    assert entry["pending_checks"] == 3
    assert entry["failed_checks"] == 1
    assert entry["blocked_checks"] == 3
    assert entry["skipped_checks"] == 1
    assert entry["checked_routes"] == 1
    assert entry["route_candidates"] == 1
    assert entry["not_tested_routes"] == 1
    assert entry["blocked_routes"] == 1
