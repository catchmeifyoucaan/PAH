from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("playwright.sync_api")

from open_kritt_engine import web_browser
from open_kritt_engine.recon import run_recon


class _AppHandler(BaseHTTPRequestHandler):
    post_events = []
    get_events = []

    def log_message(self, _format, *_args):
        return

    def _send(
        self, status: int, body: str, *, content_type: str = "text/html", headers: list[tuple[str, str]] | None = None
    ):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        self.get_events.append(self.path)
        session = "session=fixture-session" in self.headers.get("Cookie", "")
        if self.path == "/":
            return self._send(
                200,
                '<title>Fixture</title><div id="cookie-banner"><button '
                "onclick=\"document.getElementById('cookie-banner').remove()\">Reject optional cookies</button>"
                '<button>Accept all</button></div><a href="/login">Sign in</a><a href="/spa">SPA</a>'
                '<a href="/dashboard">Dashboard</a><a href="/magic-login">Email sign-in</a>',
            )
        if self.path == "/login":
            return self._send(
                200,
                '<title>Login</title><form method="post" action="/session">'
                '<input name="username" type="email"><input name="password" type="password">'
                '<button type="submit">Sign in</button></form>',
            )
        if self.path == "/magic-login":
            return self._send(
                200,
                '<title>Magic link</title><form method="post" action="/magic-send">'
                '<input name="email" type="email"><button type="submit">Send me a magic link</button></form>',
            )
        if self.path.startswith("/magic?token="):
            self.send_response(303)
            self.send_header("Location", "/dashboard")
            self.send_header("Set-Cookie", "session=fixture-session; Path=/; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/session":
            return self._send(405, "method required")
        if self.path == "/dashboard":
            if not session:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self._send(
                200,
                '<title>Dashboard</title><a href="/settings">Settings</a>'
                '<script>fetch("/api/profile").then(r=>r.json()).then(x=>document.body.dataset.user=x.name)</script>',
            )
        if self.path == "/spa":
            return self._send(
                200,
                '<title>SPA</title><script>history.pushState({}, "", "/spa/home");'
                'fetch("/api/public").catch(()=>{});'
                'fetch("/api/workflow",{method:"POST",headers:{"Content-Type":"application/json"},'
                'body:JSON.stringify({projectId:"private-workflow-value",settings:{visibility:"private"}})})'
                ".catch(()=>{})</script>",
            )
        if self.path == "/settings":
            return self._send(200, '<title>Settings</title><a href="/dashboard">Dashboard</a>')
        if self.path == "/api/profile":
            if not session:
                return self._send(401, '{"error":"login required"}', content_type="application/json")
            return self._send(200, '{"name":"fixture-user"}', content_type="application/json")
        if self.path == "/api/public":
            return self._send(200, '{"ok":true}', content_type="application/json")
        return self._send(404, "not found")

    def do_POST(self):
        if self.path == "/magic-send":
            length = int(self.headers.get("Content-Length", "0"))
            values = parse_qs(self.rfile.read(length).decode("utf-8"))
            self.post_events.append({"magic_email_present": bool(values.get("email"))})
            return self._send(200, "Check your email for your sign-in link")
        if self.path == "/api/workflow":
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            self.post_events.append(
                {
                    "workflow_project_id_present": bool(payload.get("projectId")),
                    "workflow_visibility_present": bool((payload.get("settings") or {}).get("visibility")),
                }
            )
            return self._send(200, '{"saved":true}', content_type="application/json")
        if self.path != "/session":
            return self._send(404, "not found")
        length = int(self.headers.get("Content-Length", "0"))
        values = parse_qs(self.rfile.read(length).decode("utf-8"))
        self.post_events.append(
            {"username_present": bool(values.get("username")), "password_present": bool(values.get("password"))}
        )
        if values.get("username") == ["tester@example.test"] and values.get("password") == ["fixture-password"]:
            self.send_response(303)
            self.send_header("Location", "/dashboard")
            self.send_header("Set-Cookie", "session=fixture-session; Path=/; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        return self._send(401, "invalid credentials")


def test_recon_discovers_routes_and_authenticates_against_local_fixture(tmp_path, monkeypatch):
    _AppHandler.post_events.clear()
    _AppHandler.get_events.clear()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _AppHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    scope_policy = {
        "default_state": "blocked",
        "allow_private": True,
        "hosts": [{"value": "127.0.0.1", "state": "attackable"}],
    }
    try:
        monkeypatch.setattr("open_kritt_engine.recon._tool", lambda _name, env=None: None)
        monkeypatch.setattr("open_kritt_engine.web_browser.load_mailbox", lambda *_args: {"provider": "imap"})
        controller_calls = []
        mailbox_reads = []
        auth_response_observations = []
        original_requires_auth = web_browser._response_requires_auth

        def observe_auth_response(response):
            required = original_requires_auth(response)
            if required or int(response.status) >= 300:
                auth_response_observations.append(
                    {
                        "path": urlsplit(response.url).path,
                        "status": response.status,
                        "location": urlsplit(response.headers.get("location", "")).path,
                        "requires_auth": required,
                    }
                )
            return required

        def retrieve_auth_value(*_args, **_kwargs):
            mailbox_reads.append(True)
            return {"kind": "link", "value": f"{origin}/magic?token=fixture-magic-token"}

        def action_decider(snapshot):
            controller_calls.append(snapshot)
            return {"action": "pause", "submit_text": "", "reason": "unexpected model call"}

        monkeypatch.setattr("open_kritt_engine.web_browser.retrieve_auth_value", retrieve_auth_value)
        monkeypatch.setattr("open_kritt_engine.web_browser._response_requires_auth", observe_auth_response)
        result = run_recon(
            workspace_dir=tmp_path / "workspace",
            scan={
                "target_kind": "web_app",
                "target_spec": {"entries": ["127.0.0.1"], "start_urls": [f"{origin}/"]},
            },
            policy=scope_policy,
            env={},
            auth_profiles=[
                {
                    "label": "tester",
                    "role": "user",
                    "kind": "form",
                    "status": "ready",
                    "credentials": {"username": "tester@example.test", "password": "fixture-password"},
                },
                {
                    "label": "cookie_role",
                    "role": "member",
                    "kind": "cookie",
                    "status": "ready",
                    "headers": {"Cookie": "session=fixture-session"},
                },
                {
                    "label": "magic_user",
                    "role": "passwordless",
                    "kind": "form",
                    "status": "ready",
                    "credentials": {"username": "magic@example.test"},
                    "mailbox": {
                        "status": "ready",
                        "secret_ref": "fixture-mailbox.json",
                        "address": "magic@example.test",
                    },
                },
            ],
            data_dir=tmp_path,
            scan_id=8,
            action_decider=action_decider,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    routes = {(row["method"], row["url"], tuple(row.get("auth_profiles") or [])) for row in result.endpoints}
    auth_results = result.target_profile["auth_results"]
    assert auth_results[0]["status"] == "authenticated", (
        auth_results,
        result.errors,
        sorted(routes),
        _AppHandler.post_events,
    )
    assert auth_results[1]["status"] == "authenticated", (
        auth_results[1],
        result.errors,
        _AppHandler.get_events,
        auth_response_observations,
    )
    assert auth_results[2]["status"] == "authenticated", (auth_results[2], result.errors)
    assert mailbox_reads
    assert any(path.startswith("/magic?token=") for path in _AppHandler.get_events)
    assert {"username_present": True, "password_present": True} in _AppHandler.post_events
    assert {"magic_email_present": True} in _AppHandler.post_events
    assert controller_calls == []
    assert any(
        method == "GET" and url == f"{origin}/settings" and "tester" in profiles for method, url, profiles in routes
    ), sorted(routes)
    assert any(
        method == "GET" and url == f"{origin}/api/profile" and "tester" in profiles for method, url, profiles in routes
    )
    assert any(
        method == "GET" and url == f"{origin}/api/profile" and "cookie_role" in profiles
        for method, url, profiles in routes
    )
    workflow_endpoint = next(row for row in result.endpoints if row["url"] == f"{origin}/api/workflow")
    assert workflow_endpoint["method"] == "POST"
    assert {"projectId", "settings", "visibility"} <= set(workflow_endpoint["body_params"])
    assert any(
        transition["kind"] == "form_action" and transition["to_url"] == f"{origin}/session"
        for transition in result.target_profile["workflow_transitions"]
    )
    assert any(
        transition["kind"] == "linked_route" and transition["to_url"] == f"{origin}/dashboard"
        for transition in result.target_profile["workflow_transitions"]
    )
    assert any(event.get("workflow_project_id_present") for event in _AppHandler.post_events)
    assert any(page["url"].endswith(("/spa", "/spa/home")) for page in result.target_profile["pages_checked"])
    reachability = result.target_profile["phase_outcomes"]["reachability"]
    assert reachability["state"] == "complete"
    assert reachability["hosts_checked"] == 1
    assert reachability["reachable_responses"] >= 1
    assert all(endpoint.get("host") == "127.0.0.1" for endpoint in result.endpoints)
    form_endpoint = next(row for row in result.endpoints if row["url"] == f"{origin}/session")
    assert {"username", "password"} <= set(form_endpoint["params"])
    saved_state = json.loads((tmp_path / "auth-profiles" / "8" / ".tester.127.0.0.1.session.json").read_text())
    assert {cookie["name"] for cookie in saved_state["cookies"]} == {"session"}
    assert "fixture-password" not in json.dumps(result.as_dict())
    assert "fixture-magic-token" not in json.dumps(result.as_dict())
    assert "private-workflow-value" not in json.dumps(result.as_dict())
