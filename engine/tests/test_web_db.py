from open_kritt_engine.db import Database, _surface_observations


class FakeCursor:
    def __init__(self, result):
        self.result = result

    def fetchone(self):
        return self.result

    def fetchall(self):
        return self.result or []


class FakeConnection:
    def __init__(self, *results):
        self.results = list(results)
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((" ".join(sql.split()), params))
        result = self.results.pop(0) if self.results else None
        return FakeCursor(result)


def test_load_web_surface_parses_policy_and_keeps_attackable_endpoints():
    conn = FakeConnection(
        {"id": 7, "workflow_id": 3, "scope_policy": '{"hosts": [{"value": "app.test", "state": "attackable"}]}'},
        [
            {"id": 1, "value": "app.test", "state": "attackable", "source": "uploaded", "tech": None},
            {"id": 2, "value": "dev.test", "state": "blocked", "source": "discovered", "tech": None},
        ],
        [
            {
                "id": 9,
                "target_id": 1,
                "method": "POST",
                "url": "https://app.test/a",
                "path": "/a",
                "params": ["q", "profileId"],
                "body_params": ["profileId"],
            }
        ],
    )
    surface = Database("postgresql://unused").load_web_surface(conn, 7)
    assert surface["workflow_id"] == 3
    assert surface["scope_policy"]["hosts"][0]["value"] == "app.test"
    assert [endpoint["id"] for endpoint in surface["endpoints"]] == [9]
    assert surface["endpoints"][0]["body_params"] == ["profileId"]
    assert "t.state = 'attackable'" in conn.calls[2][0]
    assert "e.body_params" in conn.calls[2][0]


def test_insert_web_tasks_counts_only_new_rows():
    conn = FakeConnection({"id": 1}, None, {"id": 2})
    inserted = Database("postgresql://unused").insert_web_tasks(
        conn,
        scan_id=7,
        campaign_id=3,
        tasks=[
            {
                "target_id": 1,
                "endpoint_id": 9,
                "vuln_class": "xss",
                "priority": 50,
                "input": {"url": "https://app.test"},
            },
            {"target_id": 1, "endpoint_id": 9, "vuln_class": "xss", "priority": 50, "input": {}},
            {"target_id": 1, "endpoint_id": 9, "vuln_class": "sqli", "priority": 90, "input": {"params": ["q"]}},
        ],
    )
    assert inserted == 2
    assert all("ON CONFLICT DO NOTHING" in call[0] for call in conn.calls)


def test_claim_web_tasks_marks_rows_running_and_bounds_the_claim():
    conn = FakeConnection([{"id": 4, "state": "running", "attempts": 1}])
    rows = Database("postgresql://unused").claim_web_tasks(conn, 7, limit=2)
    sql, params = conn.calls[0]
    assert rows[0]["id"] == 4
    assert "state = 'running'" in sql
    assert "FOR UPDATE SKIP LOCKED" in sql
    assert params == (7, 2)


def test_finish_web_task_and_counts_persist_expected_fields():
    conn = FakeConnection(None, None, [{"state": "done", "count": 2}, {"state": "pending", "count": 1}])
    db = Database("postgresql://unused")
    db.finish_web_task(
        conn,
        4,
        state="done",
        summary="confirmed",
        result={"findings": 1},
        vulnerability_id=12,
    )
    sql, params = conn.calls[1]
    assert "vulnerability_id = %s" in sql
    assert params[-1] == 4
    assert db.web_task_counts(conn, 7) == {"done": 2, "pending": 1}


def test_ensure_web_recon_metadata_anchors_to_live_surface_step():
    conn = FakeConnection(
        None,
        {"step_ids": [23, 24]},
        [{"id": 23, "name": "Map the live surface"}, {"id": 24, "name": "Attack priority endpoints"}],
        None,
        {"id": 901},
    )
    metadata_id = Database("postgresql://unused").ensure_web_recon_metadata(
        conn,
        scan={"id": 6, "workflow_id": 8},
        model="gpt-6-luna",
        harness="codex",
        thinking_effort="max",
        model_provider="codex",
    )

    assert metadata_id == 901
    insert_sql, insert_params = conn.calls[-1]
    assert insert_sql.startswith("INSERT INTO workflows.step_metadata")
    assert insert_params["step_id"] == 23
    assert insert_params["status"] == "running"
    assert insert_params["phase"] == "recon"
    assert "model workflow steps are not run" in insert_params["prompt_template"]


def test_ensure_web_recon_metadata_reuses_existing_anchor():
    conn = FakeConnection(
        None,
        {"step_ids": [23, 24]},
        [{"id": 23, "name": "Map the live surface"}, {"id": 24, "name": "Attack priority endpoints"}],
        {"id": 777},
    )
    metadata_id = Database("postgresql://unused").ensure_web_recon_metadata(
        conn,
        scan={"id": 6, "workflow_id": 8},
        model="gpt-6-luna",
        harness="codex",
        thinking_effort="max",
        model_provider="codex",
    )

    assert metadata_id == 777
    assert len(conn.calls) == 4


def test_security_success_count_excludes_surface_inventory():
    conn = FakeConnection({"count": 1})

    assert Database("postgresql://unused").web_security_task_success_count(conn, 7) == 1
    sql, params = conn.calls[0]
    assert "vuln_class <> 'surface_discovery'" in sql
    assert "state IN ('done', 'no_signal')" in sql
    assert params == (7,)


def test_upsert_promotes_discovered_host_only_from_scope_checked_input():
    conn = FakeConnection({"id": 4})
    Database("postgresql://unused").upsert_web_surface(
        conn,
        scan_id=7,
        targets=[{"value": "api.example.test", "state": "attackable", "source": "wildcard_scope"}],
        endpoints=[],
    )

    sql, params = conn.calls[0]
    assert "WHEN public.scan_targets.state = 'attackable' THEN 'attackable'" in sql
    assert "WHEN public.scan_targets.state = 'attackable' AND EXCLUDED.state <> 'attackable'" in sql
    assert params[2:4] == ("attackable", "wildcard_scope")


def test_upsert_web_surface_persists_request_body_field_names():
    conn = FakeConnection({"id": 4}, None)
    Database("postgresql://unused").upsert_web_surface(
        conn,
        scan_id=7,
        targets=[{"value": "app.test", "state": "attackable", "source": "uploaded"}],
        endpoints=[
            {
                "host": "app.test",
                "method": "POST",
                "url": "https://app.test/api/profile",
                "path": "/api/profile",
                "params": ["profileId", "displayName"],
                "body_params": ["profileId", "displayName"],
            }
        ],
    )

    sql, params = conn.calls[1]
    assert "body_params" in sql
    assert params[5].obj == ["profileId", "displayName"]
    assert params[6].obj == ["profileId", "displayName"]


def test_upsert_web_surface_records_status_and_source_provenance():
    conn = FakeConnection({"id": 4}, None)
    Database("postgresql://unused").upsert_web_surface(
        conn,
        scan_id=7,
        targets=[{"value": "app.test", "state": "attackable", "source": "wildcard_scope"}],
        endpoints=[
            {
                "host": "app.test",
                "method": "GET",
                "url": "https://app.test/api/profile",
                "path": "/api/profile",
                "source": "crawl,javascript",
                "response_status": 401,
                "content_type": "application/json",
            }
        ],
    )

    target_sql, target_params = conn.calls[0]
    endpoint_sql, endpoint_params = conn.calls[1]
    assert "observations" in target_sql
    assert "DISTINCT ON" in target_sql
    assert target_params[5].obj[0]["source"] == "wildcard_scope"
    assert target_params[5].obj[0]["scope_decision"] == "attackable"
    assert "response_status" in endpoint_sql and "observations" in endpoint_sql
    assert "DISTINCT ON" in endpoint_sql
    assert endpoint_params[10] == 401
    assert {row["source"] for row in endpoint_params[11].obj} == {"crawl", "javascript"}
    assert all(row["scope_decision"] == "attackable" for row in endpoint_params[11].obj)
    by_source = {row["source"]: row for row in endpoint_params[11].obj}
    assert by_source["crawl"]["response_status"] == 401
    assert "response_status" not in by_source["javascript"]


def test_static_javascript_observation_does_not_claim_live_response_metadata():
    observations = _surface_observations(
        {
            "source": "crawl,javascript",
            "_observation_sources": ["javascript"],
            "response_status": 200,
        },
        scope_decision="attackable",
    )

    assert [row["source"] for row in observations] == ["javascript"]
    assert "response_status" not in observations[0]
    assert observations[0]["scope_decision"] == "attackable"
    assert (
        _surface_observations(
            {"source": "crawl,javascript", "_observation_sources": []},
            scope_decision="attackable",
        )
        == []
    )


def test_reconcile_web_tasks_refreshes_pending_input_when_recon_adds_evidence():
    conn = FakeConnection({"id": 55})
    Database("postgresql://unused").reconcile_web_tasks(
        conn,
        scan_id=7,
        campaign_id=3,
        tasks=[
            {
                "target_id": 1,
                "endpoint_id": 9,
                "vuln_class": "sqli",
                "auth_profile": "none",
                "priority": 80,
                "input": {
                    "url": "https://app.test/api/search?q=",
                    "method": "GET",
                    "params": ["q"],
                    "discovery_sources": ["historical_archive", "javascript"],
                    "candidate_routes": [
                        {
                            "endpoint_id": 9,
                            "url": "https://app.test/api/search?q=",
                            "method": "GET",
                            "params": ["q"],
                        }
                    ],
                },
            }
        ],
    )

    sql, params = conn.calls[0]
    assert "state IN ('grouped', 'pending')" in sql
    assert "input = EXCLUDED.input" in sql
    assert params[-1].obj["discovery_sources"] == ["historical_archive", "javascript"]


def test_failed_route_family_representative_releases_grouped_aliases():
    conn = FakeConnection({"input": {}, "result": None, "summary": None}, None, None)
    Database("postgresql://unused").finish_web_task(
        conn,
        44,
        state="failed",
        summary="harness error",
        result={"diagnostic": {"code": "model_process_error", "retryable": True}},
    )
    assert len(conn.calls) == 3
    alias_sql, alias_params = conn.calls[2]
    assert "state = 'grouped'" in alias_sql
    assert "state = 'pending'" in alias_sql
    assert "result->>'grouped_into' = %s" in alias_sql
    assert alias_params == (44, "44")


def test_promote_web_finding_only_captures_first_pass_validator_evidence():
    conn = FakeConnection({"id": 55})
    artifact_id = Database("postgresql://unused").promote_web_finding(
        conn,
        scan_id=7,
        vulnerability_id=12,
        metadata_id=3,
        artifact_payload={
            "kind": "web_validation",
            "status": "confirmed",
            "detail": "Location redirect",
            "suggestedReplayCommand": "curl -sS -D - https://app.test/x?q=1",
        },
        artifact_path="evidence/validators/task-4-open_redirect.json",
        manifest_sha256="c" * 64,
    )
    assert artifact_id == 55
    insert_sql, insert_params = conn.calls[0]
    assert "INSERT INTO public.pah_artifacts" in insert_sql
    assert insert_params["kind"] == "web_validation"
    assert insert_params["status"] == "captured"
    assert insert_params["command"] is None
    assert insert_params["exit_code"] is None
    assert insert_params["stdout_sha256"] is None
    assert insert_params["stderr_sha256"] is None
    assert insert_params["payload"].obj["assertion"]["decisive"] is True
    assert insert_params["payload"].obj["validatorStatus"] == "confirmed"
    assert insert_params["payload"].obj["suggestedReplayCommand"] == "curl -sS -D - https://app.test/x?q=1"
    assert insert_params["payload"].obj["independentReplay"] is False
    assert len(conn.calls) == 1


def test_update_web_campaign_only_writes_known_columns():
    conn = FakeConnection(None)
    Database("postgresql://unused").update_web_campaign(
        conn,
        7,
        state="running",
        phase="attack",
        counters={"solvers": 1},
        not_a_column="ignored",
    )
    sql, params = conn.calls[0]
    assert "not_a_column" not in sql
    assert "state = %s" in sql and "counters = %s" in sql
    assert params[-1] == 7
