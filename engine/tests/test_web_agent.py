import json

from open_kritt_engine.web_agent import (
    extract_tool_activity,
    lead_agent_prompt,
    lead_agent_schema,
    normalize_agent_payload,
)


def test_lead_agent_schema_requires_a_whole_hunt_checkpoint():
    schema = lead_agent_schema()
    required = set(schema["required"])
    assert {
        "summary",
        "continue_review",
        "next_focus",
        "next_focus_evidence_basis",
        "findings",
        "endpoints",
        "browser_requests",
        "route_outcomes",
        "delegations",
        "blockers",
    } <= required


def test_lead_agent_prompt_pins_model_context_and_keeps_browser_targeted():
    prompt = lead_agent_prompt(
        scan_id=4,
        target={"target_kind": "domain", "target_spec": {"entries": ["*.example.test"]}},
        policy={"hosts": [{"value": "*.example.test", "state": "attackable"}]},
        target_profile={},
        skills=[],
        checkpoint={},
        artifact_paths=[],
        identity_aliases={"primary": "test-role"},
        concurrency=3,
        turn=2,
    )
    assert "selected model and provider are fixed" in prompt.lower()
    assert "Do not send every crawled route to Chromium" in prompt
    assert "test-role" in prompt
    assert "*.example.test" in prompt


def test_normalize_agent_payload_preserves_decisions_without_claiming_missing_work():
    normalized = normalize_agent_payload(
        {
            "summary": "Mapped the API and found a controlled test path.",
            "continue_review": True,
            "next_focus": "Compare the two supplied roles on the same test object.",
            "next_focus_evidence_basis": "The API returned an object reference.",
            "next_focus_stop_condition": "Stop after both role controls are recorded.",
            "findings": [],
            "endpoints": [],
            "browser_requests": [],
            "route_outcomes": [],
            "delegations": [],
            "blockers": [],
        }
    )
    assert normalized["continue_review"] is True
    assert normalized["next_focus"].startswith("Compare")
    assert normalized["findings"] == []


def test_invalid_agent_output_remains_resumable_and_does_not_invent_findings():
    normalized = normalize_agent_payload("unstructured output")
    assert normalized["continue_review"] is True
    assert normalized["findings"] == []
    assert "invalid_agent_result" in normalized["blockers"]


def test_extract_tool_activity_records_commands_and_browser_tool_calls():
    events = [
        {
            "type": "item.started",
            "payload": {
                "item": {
                    "id": "cmd-1",
                    "type": "command_execution",
                    "command": "kritt-request --url https://app.test/api",
                }
            },
        },
        {
            "type": "item.completed",
            "payload": {
                "item": {
                    "id": "cmd-1",
                    "type": "command_execution",
                    "command": "kritt-request --url https://app.test/api",
                    "exit_code": 0,
                }
            },
        },
        {
            "type": "assistant",
            "message": {
                "content": [
                    {
                        "type": "tool_use",
                        "id": "browser-1",
                        "name": "browser",
                        "input": {"url": "https://app.test/login"},
                    }
                ]
            },
        },
        {
            "type": "item.completed",
            "payload": {
                "item": {
                    "id": "cmd-2",
                    "type": "command_execution",
                    "command": 'kritt-request --url "https://app.test/api?email=private@example.test" --data \'{"password":"do-not-store"}\'',
                }
            },
        },
    ]
    activity = extract_tool_activity("\n".join(json.dumps(event) for event in events))

    assert len(activity) == 4
    assert activity[0]["state"] == "started"
    assert activity[1]["state"] == "completed"
    assert activity[1]["exit_code"] == 0
    assert activity[2]["tool"] == "browser"
    assert "do-not-store" not in activity[3]["command"]
    assert "private@example.test" not in activity[3]["command"]
