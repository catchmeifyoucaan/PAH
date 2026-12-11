import json
import socket
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from open_kritt_engine.recon import (
    endpoints_from_urls,
    parse_httpx_jsonl,
    parse_katana_jsonl,
    parse_subfinder_lines,
    recon_plan,
    scope_targets,
)
from open_kritt_engine.scope_proxy import ScopeLimiter, ScopeProxyServer
from open_kritt_engine.web_browser import _navigate_auth
from open_kritt_engine.web_scope import decide, is_control_plane_host, is_private_address, scope_state


def policy(**overrides):
    data = {
        "mode": "standard",
        "default_state": "blocked",
        "hosts": [
            {"value": "app.example.com", "state": "attackable"},
            {"value": "read.example.com", "state": "visit_only"},
            {"value": "admin.example.com", "state": "blocked"},
            {"value": "*.wild.example.com", "state": "attackable"},
        ],
        "protected_urls": ["https://app.example.com/account"],
        "rate_limit_rps": 20,
        "max_requests": 100,
        "allow_private": False,
        "allow_destructive": False,
    }
    data.update(overrides)
    return data


def test_scope_defaults_to_deny_and_honors_wildcards():
    assert scope_state(policy(), "app.example.com") == "attackable"
    assert scope_state(policy(), "api.wild.example.com") == "attackable"
    assert scope_state(policy(), "unlisted.test") == "blocked"
    assert scope_state(policy(), "admin.example.com") == "blocked"
    assert decide(policy(), host="unlisted.test").allowed is False
    assert decide(policy(), host="app.example.com", method="GET").allowed is True


def test_more_specific_wildcard_scope_rules_override_broader_rules():
    scoped = {
        "default_state": "blocked",
        "hosts": [
            {"value": "*.example.com", "state": "attackable"},
            {"value": "*.dev.example.com", "state": "blocked"},
        ],
    }
    assert scope_state(scoped, "api.example.com") == "attackable"
    assert scope_state(scoped, "staging.dev.example.com") == "blocked"
    assert decide(scoped, host="staging.dev.example.com", method="GET").allowed is False


def test_visit_only_and_destructive_methods_are_enforced():
    assert decide(policy(), host="read.example.com", method="GET").allowed is True
    read_write = decide(policy(), host="read.example.com", method="POST")
    assert read_write.allowed is False
    assert "read-only" in read_write.reason

    delete = decide(policy(), host="app.example.com", method="DELETE")
    assert delete.allowed is False
    assert "destructive" in delete.reason

    permissive = decide(policy(mode="permissive", allow_destructive=True), host="app.example.com", method="DELETE")
    assert permissive.allowed is True


def test_discovered_auth_origin_is_runtime_only_and_never_attackable(tmp_path):
    scope_path = tmp_path / "SCOPE.json"
    original = policy(hosts=[{"value": "app.example.com", "state": "attackable"}])
    scope_path.write_text(json.dumps(original), encoding="utf-8")
    proxy = ScopeProxyServer(original, bind_host="127.0.0.1")
    proxy.policy_path = scope_path

    assert proxy.allow_auth_origin("login.identity.test") is True
    assert scope_state(proxy.policy, "login.identity.test") == "auth_only"
    assert decide(proxy.policy, host="login.identity.test", method="POST").allowed is True
    assert decide(proxy.policy, host="login.identity.test", method="PUT").allowed is False
    assert proxy.allow_auth_origin("api.openai.com") is False
    assert scope_targets({"target_spec": {"entries": ["app.example.com", "login.identity.test"]}}, proxy.policy) == [
        "app.example.com"
    ]
    # Runtime IdP permission is not written to the policy used by later attack agents.
    saved = json.loads(scope_path.read_text(encoding="utf-8"))
    assert all(host["value"] != "login.identity.test" for host in saved["hosts"])


def test_browser_auth_navigation_only_extends_scope_for_identity_routes():
    scoped = policy(hosts=[{"value": "app.example.com", "state": "attackable"}], protected_urls=[])

    class Page:
        url = "https://app.example.com/login"

        def route(self, _pattern, handler):
            self.handler = handler

    class Route:
        def __init__(self, url, *, previous_url=None, method="GET", navigation=True):
            previous = SimpleNamespace(url=previous_url) if previous_url else None
            self.request = SimpleNamespace(
                url=url,
                method=method,
                headers={},
                redirected_from=previous,
                is_navigation_request=lambda: navigation,
            )
            self.outcome = None

        def continue_(self, headers=None):
            self.outcome = ("continue", headers)

        def abort(self, _reason):
            self.outcome = ("abort", None)

    page = Page()
    auth_origins = set()

    def allow(host):
        scoped["hosts"].append({"value": host, "state": "auth_only"})
        return True

    _navigate_auth(
        page,
        page.url,
        {"app.example.com"},
        scoped,
        allow,
        auth_origins,
    )

    auth_redirect = Route(
        "https://login.identity.test/oauth2/authorize?client_id=test",
        previous_url=page.url,
    )
    page.handler(auth_redirect)
    assert auth_redirect.outcome == ("continue", None)
    assert "login.identity.test" in auth_origins

    unexpected_redirect = Route("https://evil.example.test/collect", previous_url=page.url)
    page.handler(unexpected_redirect)
    assert unexpected_redirect.outcome == ("abort", None)

    unsafe_idp_request = Route("https://login.identity.test/oauth2/authorize", method="PUT")
    page.handler(unsafe_idp_request)
    assert unsafe_idp_request.outcome == ("abort", None)


def test_private_addresses_are_blocked_unless_explicitly_allowed():
    decision = decide(
        policy(hosts=[{"value": "internal.test", "state": "attackable"}]),
        host="internal.test",
        resolved_addresses=["10.0.0.7"],
    )
    assert decision.allowed is False
    assert "private" in decision.reason
    allowed = decide(
        policy(hosts=[{"value": "internal.test", "state": "attackable"}], allow_private=True),
        host="internal.test",
        resolved_addresses=["10.0.0.7"],
    )
    assert allowed.allowed is True
    assert is_private_address("169.254.169.254")
    assert is_private_address("::1")
    assert not is_private_address("93.184.216.34")


def test_protected_urls_and_control_plane_hosts():
    denied = decide(policy(), url="https://app.example.com/account/settings", method="GET")
    assert denied.allowed is False
    assert "protected" in denied.reason
    assert decide(policy(), host="api.openai.com").allowed is True
    assert is_control_plane_host("api.openai.com")


def test_scope_targets_skips_blocked_and_visit_only_hosts():
    scan = {
        "target_kind": "domain_list",
        "target_spec": {
            "entries": ["app.example.com", "read.example.com", "admin.example.com", "evil.test"],
            "start_urls": ["https://app.example.com/login"],
        },
    }
    assert scope_targets(scan, policy()) == ["app.example.com"]


def test_recon_plan_is_fixed_argv_and_accepts_a_missing_toolchain(monkeypatch):
    monkeypatch.setattr("open_kritt_engine.recon._tool", lambda name, env=None: None)
    steps, skipped = recon_plan(
        kind="domain",
        hosts=["app.example.com"],
        start_urls=["https://app.example.com"],
        policy=policy(),
        wildcard_roots=["example.com"],
    )
    assert steps == []
    assert {item["tool"] for item in skipped} >= {"subfinder", "gau", "dnsx", "httpx", "katana"}

    monkeypatch.setattr("open_kritt_engine.recon._tool", lambda name, env=None: f"/usr/bin/{name}")
    steps, skipped = recon_plan(
        kind="domain",
        hosts=["app.example.com"],
        start_urls=["https://app.example.com"],
        policy=policy(),
        wildcard_roots=["example.com"],
    )
    assert skipped == []
    assert [step.name for step in steps] == ["subfinder", "gau", "dnsx", "httpx", "katana"]
    assert all("-silent" in step.argv for step in steps if step.name in {"subfinder", "dnsx", "httpx", "katana"})
    gau = next(step for step in steps if step.name == "gau")
    assert "--providers" in gau.argv


def test_recon_output_parsers_normalize_into_endpoints():
    httpx_rows = parse_httpx_jsonl(
        [
            json.dumps({"url": "https://app.example.com/login?next=/home", "status_code": 200, "tech": ["React"]}),
            "not json",
        ]
    )
    assert httpx_rows[0]["host"] == "app.example.com"
    crawl_rows = parse_katana_jsonl([json.dumps({"request": {"url": "https://app.example.com/api/users?id=1"}})])
    endpoints = endpoints_from_urls(httpx_rows) + endpoints_from_urls(crawl_rows)
    assert {(endpoint["method"], endpoint["path"]) for endpoint in endpoints} == {
        ("GET", "/login"),
        ("GET", "/api/users"),
    }
    assert endpoints[0]["params"] == ["next"]
    assert parse_subfinder_lines(["a.example.com", "a.example.com", "b.example.com"]) == [
        "a.example.com",
        "b.example.com",
    ]


def test_rate_limiter_honors_rps_without_a_campaign_wide_request_ceiling():
    limiter = ScopeLimiter(max_requests=2, rate_limit_rps=20)
    assert limiter.check("app.example.com") is None
    assert limiter.check("app.example.com") is None
    assert limiter.check("app.example.com") is None
    assert limiter.total == 3

    slow = ScopeLimiter(max_requests=2, rate_limit_rps=0.0001)
    assert slow.rate_limit_rps == 0.1


def test_scope_proxy_forwards_allowed_requests_and_blocks_others(tmp_path):
    target = socket.socket()
    target.bind(("127.0.0.1", 0))
    target.listen(1)
    target_port = target.getsockname()[1]

    def serve_once():
        connection, _address = target.accept()
        request = connection.recv(65536)
        assert b"X-Kritt-Testing: open-kritt" in request
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        connection.close()

    import threading

    thread = threading.Thread(target=serve_once, daemon=True)
    thread.start()

    scoped = policy(
        hosts=[
            {"value": "127.0.0.1", "state": "attackable"},
            {"value": "blocked.example.com", "state": "blocked"},
        ],
        allow_private=True,
        protected_urls=[],
    )
    log_path = tmp_path / "scope.jsonl"
    proxy = ScopeProxyServer(scoped, log_path=log_path, bind_host="127.0.0.1")
    proxy.start()
    try:
        proxy_url = f"http://127.0.0.1:{proxy.port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
        with opener.open(f"http://127.0.0.1:{target_port}/hello", timeout=10) as response:
            assert response.status == 200
            assert response.read() == b"ok"

        blocked = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
        try:
            blocked.open("http://blocked.example.com/secret", timeout=10)
            raise AssertionError("out-of-scope request should have been blocked")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            payload = json.loads(exc.read())
            assert payload["host"] == "blocked.example.com"
    finally:
        proxy.stop()
        target.close()

    entries = [json.loads(line) for line in Path(log_path).read_text(encoding="utf-8").splitlines()]
    assert any(entry["allowed"] for entry in entries)
    denied = [entry for entry in entries if not entry["allowed"]]
    assert denied and denied[0]["host"] == "blocked.example.com"
    assert denied[0]["state"] == "blocked"
