from datetime import datetime, timedelta, timezone

from open_kritt_engine.web_campaign import (
    classify_endpoint,
    controlled_object_for_task,
    default_budget,
    finding_key,
    finding_matches_task,
    lead_tasks,
    normalize_solver_payload,
    plan_tasks,
    solver_schema,
    stop_reason,
    target_health,
)


def policy(hosts):
    return {"mode": "standard", "default_state": "blocked", "hosts": hosts}


def surface(endpoints, hosts=None):
    hosts = hosts or [{"id": 1, "value": "app.test", "state": "attackable"}]
    return {
        "targets": hosts,
        "endpoints": endpoints,
        "scope_policy": policy([{"value": h["value"], "state": h["state"]} for h in hosts]),
    }


def test_classification_uses_parameter_and_path_hints():
    by_name = {
        item["vuln_class"] for item in classify_endpoint({"method": "GET", "path": "/search", "params": ["q", "next"]})
    }
    assert {"xss", "sqli", "open_redirect", "ssrf"} <= by_name

    admin = classify_endpoint({"method": "GET", "path": "/admin/users/42", "params": []})
    assert {"access_control", "broken_function_authorization", "idor"} <= {item["vuln_class"] for item in admin}

    upload = classify_endpoint({"method": "POST", "path": "/avatar/upload", "params": []})
    assert "unrestricted_upload" in {item["vuln_class"] for item in upload}


def test_plan_only_targets_attackable_hosts():
    planned = plan_tasks(
        surface(
            [
                {"id": 10, "target_id": 1, "method": "GET", "url": "https://app.test/a", "path": "/a", "params": ["q"]},
                {"id": 11, "target_id": 2, "method": "GET", "url": "https://dev.test/b", "path": "/b", "params": ["q"]},
            ],
            hosts=[
                {"id": 1, "value": "app.test", "state": "attackable"},
                {"id": 2, "value": "dev.test", "state": "visit_only"},
            ],
        )
    )
    assert planned
    assert {task["target_id"] for task in planned} == {1}
    assert all(task["endpoint_id"] == 10 for task in planned)
    assert planned[0]["priority"] >= planned[-1]["priority"]


def test_plan_groups_repeated_object_routes_and_records_deferred_members():
    endpoints = [
        {
            "id": index,
            "target_id": 1,
            "method": "GET",
            "url": f"https://app.test/items/{index}?q=x",
            "path": f"/items/{index}",
            "params": ["q"],
        }
        for index in range(1, 101)
    ]
    planned = plan_tasks(surface(endpoints), limit=10)
    assert len(planned) == len({task["vuln_class"] for task in planned})
    assert len(planned) <= 10
    assert all(task["input"]["family_member_count"] == 100 for task in planned)
    assert all(len(task["input"]["candidate_routes"]) == 3 for task in planned)
    assert all(task["input"]["family_deferred_count"] == 97 for task in planned)


def test_plan_is_empty_without_an_attackable_host():
    planned = plan_tasks(
        surface(
            [{"id": 10, "target_id": 1, "method": "GET", "url": "https://app.test/", "path": "/", "params": ["q"]}],
            hosts=[{"id": 1, "value": "app.test", "state": "blocked"}],
        )
    )
    assert planned == []


def test_plan_accepts_subdomains_authorized_by_wildcard_policy():
    target = surface(
        [
            {
                "id": 24,
                "target_id": 2,
                "method": "GET",
                "url": "https://api.example.test/api/users",
                "path": "/api/users",
                "params": ["user_id"],
            }
        ],
        hosts=[{"id": 2, "value": "api.example.test", "state": "attackable"}],
    )
    target["scope_policy"] = policy([{"value": "*.example.test", "state": "attackable"}])

    planned = plan_tasks(target)

    assert planned
    assert all(task["target_id"] == 2 for task in planned)


def test_plan_blocks_subdomains_without_explicit_wildcard_scope():
    target = surface(
        [
            {
                "id": 25,
                "target_id": 2,
                "method": "GET",
                "url": "https://api.example.test/api/users",
                "path": "/api/users",
                "params": ["user_id"],
            }
        ],
        hosts=[{"id": 2, "value": "api.example.test", "state": "attackable"}],
    )
    target["scope_policy"] = policy([{"value": "example.test", "state": "attackable"}])

    assert plan_tasks(target) == []


def test_target_profile_selects_api_workflows_and_auth_role_tasks():
    target = surface(
        [
            {
                "id": 31,
                "target_id": 1,
                "method": "POST",
                "url": "https://app.test/graphql",
                "path": "/graphql",
                "params": [],
                "auth_profiles": ["none", "admin", "analyst"],
            }
        ]
    )
    target["target_profile"] = {
        "workflow_hints": ["graphql_api", "spa"],
        "technologies": [{"name": "Next.js"}],
    }

    planned = plan_tasks(target)
    classes = {task["vuln_class"] for task in planned}
    profiles = {task["auth_profile"] for task in planned}
    task_input = planned[0]["input"]
    assert {"access_control", "idor"} <= classes
    assert profiles == {"none", "admin", "analyst"}
    assert task_input["workflow_hints"] == ["graphql_api", "spa"]
    assert task_input["technologies"] == ["Next.js"]


def test_unready_auth_identity_does_not_remove_anonymous_tasks():
    target = surface(
        [
            {
                "id": 32,
                "target_id": 1,
                "method": "GET",
                "url": "https://app.test/api/users/42",
                "path": "/api/users/42",
                "params": [],
                "auth_profiles": ["unready-member"],
            }
        ]
    )

    planned = plan_tasks(target)

    assert any(task["auth_profile"] == "none" for task in planned)
    assert any(task["auth_profile"] == "unready-member" for task in planned)


def test_object_authorization_checks_keep_each_object_route_separate():
    target = surface(
        [
            {
                "id": endpoint_id,
                "target_id": 1,
                "method": "GET",
                "url": f"https://app.test/api/users/{object_id}",
                "path": f"/api/users/{object_id}",
                "params": [],
            }
            for endpoint_id, object_id in ((41, 1001), (42, 1002))
        ]
    )

    planned = plan_tasks(target)
    object_tasks = [task for task in planned if task["vuln_class"] in {"idor", "broken_object_property_authorization"}]

    assert {task["endpoint_id"] for task in object_tasks} == {41}
    assert all(
        {route["endpoint_id"] for route in task["input"]["candidate_routes"]} == {41, 42} for task in object_tasks
    )
    assert all(task["input"]["family_deferred_count"] == 0 for task in object_tasks)


def test_route_tasks_sample_equivalent_routes_and_keep_deferred_count():
    target = surface(
        [
            {
                "id": endpoint_id,
                "target_id": 1,
                "method": "GET",
                "url": f"https://app.test/search?q={endpoint_id}",
                "path": "/search",
                "params": ["q"],
            }
            for endpoint_id in range(1, 16)
        ]
    )

    planned = plan_tasks(target)

    assert planned
    assert all(len(task["input"]["candidate_routes"]) == 3 for task in planned)
    assert all(task["input"]["family_deferred_count"] == 12 for task in planned)


def test_legacy_solver_budgets_do_not_limit_campaign_work():
    budget = default_budget({"wall_seconds": 60, "max_solvers": 3, "diminishing_after": 2})
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert budget == {"concurrency": 1}
    assert stop_reason({}, budget, started_at=now - timedelta(days=10), now=now) is None
    assert stop_reason({"solvers": 3000, "empty_streak": 500}, budget, started_at=now, now=now) is None


def test_solver_payload_is_normalized_and_bounded():
    payload = {
        "results": [
            {
                "summary": "reflected parameter",
                "findings": [
                    {
                        "title": "Reflected XSS",
                        "severity": "HIGH",
                        "url": "https://app.test/search?q=x",
                        "method": "get",
                        "parameter": "q",
                        "description": "payload reflected",
                        "evidence": "<script>alert(1)</script>",
                        "confidence": "signal",
                    },
                    {"title": "missing url"},
                ],
                "endpoints": [{"url": "https://app.test/new", "method": "post", "params": ["a"]}, "nope"],
                "dead_ends": ["no SQLi: boolean responses identical", ""],
            }
        ]
    }
    normalized = normalize_solver_payload(payload)
    assert normalized["findings"][0]["severity"] == "high"
    assert normalized["findings"][0]["method"] == "GET"
    assert normalized["findings"][0]["description"] == "payload reflected"
    assert normalized["findings"][0]["evidence"] == "<script>alert(1)</script>"
    assert len(normalized["findings"]) == 1
    assert normalized["rejected_finding_candidates"] == 1
    assert normalized["candidate_diagnostics"][0]["reason"] == "invalid or missing target URL"
    assert normalized["candidate_diagnostics"][0]["candidate"]["title"] == "missing url"
    assert normalized["endpoints"][0]["source"] == "solver"
    assert normalized["dead_ends"] == ["no SQLi: boolean responses identical"]


def test_leads_follow_confirmed_classes_only():
    task = {
        "endpoint_id": 5,
        "target_id": 1,
        "vuln_class": "open_redirect",
        "priority": 55,
        "input": {"url": "https://app.test/go", "method": "GET", "params": ["next"]},
    }
    leads = lead_tasks(task, [{"vuln_class": "open_redirect", "validation": "confirmed"}])
    assert [lead["vuln_class"] for lead in leads] == ["ssrf"]
    assert leads[0]["endpoint_id"] == 5
    assert "lead:" in leads[0]["input"]["reason"]

    idor = lead_tasks({**task, "vuln_class": "idor"}, [{"vuln_class": "idor", "validation": "confirmed"}])
    assert [lead["vuln_class"] for lead in idor] == ["access_control"]
    assert lead_tasks(task, [{"vuln_class": "open_redirect", "validation": "unverified"}]) == []
    assert lead_tasks(task, []) == []
    assert lead_tasks(task, [{"vuln_class": "xss"}]) == []


def test_target_health_detects_repeated_5xx_after_minimum_sample():
    assert target_health([200] * 5) is None
    assert target_health([500] * 5) is None  # too few observations to judge
    assert target_health([500, 502, 200, 503, 504, 500, 500, 500, 200, 500]) == "target_degraded"
    assert target_health([200] * 9 + [500]) is None


def test_finding_key_is_class_url_parameter_and_title():
    a = finding_key("xss", {"url": "https://app.test/?q=1", "parameter": "q", "title": "Reflected XSS"})
    b = finding_key("xss", {"url": "https://app.test/?q=2", "parameter": "q", "title": "Reflected XSS"})
    c = finding_key("sqli", {"url": "https://app.test/?q=1", "parameter": "q", "title": "Reflected XSS"})
    assert a == b
    assert a != c


def test_solver_schema_matches_the_harness_envelope():
    schema = solver_schema()
    assert schema["required"] == ["_kritt_extractor_helper", "stub", "stub_explanation", "results"]
    assert schema["properties"]["results"]["maxItems"] == 1
    assert "route_outcomes" in schema["properties"]["results"]["items"]["required"]


def test_solver_route_outcomes_are_bounded_to_input_and_missing_routes_stay_untested():
    task = {
        "input": {
            "candidate_routes": [
                {
                    "url": "https://app.test/a?token=private&field=value",
                    "method": "GET",
                    "params": ["id", "token", "field"],
                },
                {"url": "https://app.test/b", "method": "POST", "params": ["name"]},
            ]
        }
    }
    payload = {
        "results": [
            {
                "summary": "reviewed one route",
                "findings": [],
                "endpoints": [],
                "dead_ends": [],
                "route_outcomes": [
                    {
                        "url": "https://app.test/a",
                        "method": "GET",
                        "params": ["id", "token", "field"],
                        "status": "reviewed_no_lead",
                        "summary": "No reproducible lead was observed.",
                    },
                    {
                        "url": "https://outside.test/other",
                        "method": "GET",
                        "params": [],
                        "status": "reviewed_no_lead",
                        "summary": "Ignored because it was not in this task.",
                    },
                ],
            }
        ]
    }
    outcomes = normalize_solver_payload(payload, task)["route_outcomes"]
    assert [item["status"] for item in outcomes] == ["reviewed_no_lead", "not_tested"]
    assert outcomes[0]["provenance"] == "model_reported_unverified"
    assert outcomes[0]["url"] == "https://app.test/a?token=&field="
    assert "not report" in outcomes[1]["summary"]


def test_findings_must_match_a_route_and_parameter_in_this_attackable_task():
    task = {
        "input": {
            "candidate_routes": [
                {"url": "https://app.test/account?recordId=fixture-1", "method": "GET", "params": ["recordId"]}
            ]
        }
    }
    scope = policy([{"value": "app.test", "state": "attackable"}])
    finding = {
        "url": "https://app.test/account?recordId=test-value",
        "method": "GET",
        "parameter": "recordId",
    }
    assert finding_matches_task(finding, task, scope)
    assert not finding_matches_task({**finding, "url": "https://app.test/admin?recordId=test-value"}, task, scope)
    assert not finding_matches_task({**finding, "parameter": "email"}, task, scope)
    assert not finding_matches_task({**finding, "url": "https://outside.test/account?recordId=test-value"}, task, scope)
    protected = {**scope, "protected_urls": ["https://app.test/account"]}
    assert not finding_matches_task(finding, task, protected)


def test_controlled_object_matches_any_route_in_a_batched_task():
    task = {
        "vuln_class": "idor",
        "input": {
            "url": "https://app.test/api/records/first",
            "candidate_routes": [
                {"url": "https://app.test/api/records/first", "method": "GET", "params": []},
                {"url": "https://app.test/api/records?recordId=", "method": "GET", "params": ["recordId"]},
            ],
        },
    }
    controlled = {
        "url": "https://app.test/api/records?recordId=owner-fixture-7",
        "ownerLabel": "owner",
        "attackerLabel": "reader",
        "responseMarker": "synthetic-record-marker",
    }

    assert (
        controlled_object_for_task([controlled], task, owner_label="owner", ready_labels={"owner", "reader"})
        == controlled
    )
    assert (
        controlled_object_for_task([controlled], task, owner_label="reader", ready_labels={"owner", "reader"}) is None
    )
    assert controlled_object_for_task([controlled], task, owner_label="owner", ready_labels={"owner"}) is None
