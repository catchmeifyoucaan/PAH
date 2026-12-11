import json
import os
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from open_kritt_engine import harnesses
from open_kritt_engine.web_browser import (
    _request_body_parameter_names,
    _safe_cookie_rejection_button,
    _safe_endpoint,
    _safe_magic_link_button,
    browser_action_schema,
)


def test_browser_action_survives_file_and_current_codex_stream(tmp_path):
    payload = {"_kritt_extractor_helper": True, "action": "wait", "submit_text": "", "reason": "loading"}
    schema = browser_action_schema()
    assert set(schema["required"]) == set(schema["properties"])
    Draft202012Validator(schema).validate(payload)
    output = tmp_path / "output.json"
    output.write_text(json.dumps(payload))
    assert harnesses._extract_json_from_output_file(str(output)) == payload
    stream = json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(payload)}})
    assert harnesses._extract_json_from_codex_jsonl(stream) == payload


def test_browser_only_auto_rejects_explicit_optional_cookie_choices():
    assert _safe_cookie_rejection_button(["Accept all", "Reject optional cookies"]) == "Reject optional cookies"
    assert _safe_cookie_rejection_button(["Accept all", "Manage preferences"]) is None
    assert _safe_magic_link_button(["Continue", "Send me a magic link"]) == "Send me a magic link"
    assert _safe_magic_link_button(["Continue", "Delete account"]) is None


def test_browser_inventory_keeps_parameter_names_but_not_values():
    class Request:
        def __init__(self, content_type, body):
            self.headers = {"content-type": content_type}
            self.post_data = body

    request = Request(
        "application/json",
        '{"accountId":"private-object-id","settings":{"visibility":"private-value"}}',
    )
    names = _request_body_parameter_names(request)
    assert names == ["accountId", "settings", "visibility"]
    assert "private-object-id" not in json.dumps(names)
    assert "private-value" not in json.dumps(names)
    assert _request_body_parameter_names(
        Request("application/x-www-form-urlencoded", "csrf=private-token&profile.name=Alice")
    ) == ["csrf", "profile.name"]
    assert _request_body_parameter_names(
        Request("application/graphql", "mutation UpdateProfile { updateProfile { id } }")
    ) == ["graphql_operation_UpdateProfile"]


def test_browser_inventory_redacts_url_userinfo_query_values_and_fragments():
    assert _safe_endpoint("https://user:password@app.test/path?token=private&id=42#section") == (
        "https://app.test/path?token=&id="
    )


def test_controller_home_is_private_minimal_and_removed_after_failure(tmp_path, monkeypatch):
    source = tmp_path / "private-engine" / ".codex"
    source.mkdir(parents=True)
    (source / "auth.json").write_text('{"fixture":true}')
    (source / "config.toml").write_text("")
    (source / "unrelated-secret").write_text("must not copy")
    observed = []

    def fake_run(self, prompt, schema, repo_dir, model, effort, env, allow_tools):
        home = Path(env["HOME"])
        observed.append(home)
        assert home != source.parent
        if os.name != "nt":
            assert home.stat().st_mode & 0o777 == 0o700
        assert repo_dir == str(home)
        assert allow_tools is False
        credentials = Path(env["CODEX_HOME"])
        assert sorted(p.name for p in credentials.iterdir()) == ["auth.json", "config.toml"]
        if os.name != "nt":
            assert (credentials / "auth.json").stat().st_mode & 0o777 == 0o600
        raise RuntimeError("fixture provider outage")

    monkeypatch.setattr(harnesses.CodexHarness, "_run", fake_run)
    monkeypatch.setattr(harnesses, "_grant_job_temp_access", lambda *args: None)
    with pytest.raises(RuntimeError, match="fixture provider outage"):
        harnesses.CodexHarness(10).run(
            prompt="fixture",
            schema=browser_action_schema(),
            repo_dir=str(tmp_path),
            model="fixture",
            env={"HOME": str(source.parent), "CODEX_HOME": str(source), "OPEN_KRITT_JOB_UID": "12345"},
            allow_tools=False,
        )
    assert observed and not observed[0].exists()
