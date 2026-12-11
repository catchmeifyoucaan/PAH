from open_kritt_engine.web_browser import _is_auth_url, _sanitize_text, discover_in_browser
from open_kritt_engine.web_discovery import fingerprint_page, merge_profiles


def test_fingerprint_collects_stack_login_and_api_signals_without_response_content():
    profile = fingerprint_page(
        url="https://app.example.test/login",
        status=200,
        headers={"Server": "nginx", "X-Powered-By": "Express", "Set-Cookie": "connect.sid=opaque-value"},
        html=(
            '<script src="/_next/static/app.js"></script>'
            '<form action="/session" method="post"><input type="email" name="email">'
            '<input type="password" name="password"></form>'
            '<a href="/api/graphql">API</a>'
        ),
    )

    names = {item["name"] for item in profile["technologies"]}
    assert {"nginx", "Express", "Next.js", "GraphQL API"} <= names
    assert profile["login_detected"] is True
    assert any(flow["type"] == "browser_login" for flow in profile["auth_flows"])
    assert "opaque-value" not in repr(profile)
    assert "<form" not in repr(profile)


def test_profile_merge_keeps_evidence_and_workflow_hints():
    merged = merge_profiles(
        [
            fingerprint_page(
                url="https://app.example.test/",
                status=200,
                headers={},
                html='<script src="/_next/app.js"></script>',
            ),
            fingerprint_page(
                url="https://app.example.test/api-docs",
                status=200,
                headers={},
                html="swagger-ui",
            ),
        ]
    )

    assert "spa" in merged["workflow_hints"]
    assert "openapi_api" in merged["workflow_hints"]
    assert len(merged["pages_checked"]) == 2


def test_auth_redirect_recognition_is_limited_to_identity_routes_and_parameters():
    assert _is_auth_url("https://login.example.test/oauth2/authorize?client_id=app&state=opaque")
    assert _is_auth_url("https://identity.example.test/?SAMLRequest=opaque")
    assert not _is_auth_url("https://redirect.example.test/collect?campaign=login")


def test_browser_context_redacts_opaque_tokens_and_url_query_values():
    context = _sanitize_text(
        "Session: opaque-session-8F4a2c7e9D1b6A3f0C5e; "
        "Authorization: Bearer abcd1234_secretToken; "
        "https://app.example.test/callback?code=secret-code&state=secret-state"
    )

    assert "opaque-session-8F4a2c7e9D1b6A3f0C5e" not in context
    assert "abcd1234_secretToken" not in context
    assert "secret-code" not in context
    assert "secret-state" not in context
    assert "code=" in context and "state=" in context


def test_invalid_profiles_are_reported_even_when_browser_launch_fails(monkeypatch):
    import sys
    from types import ModuleType

    class BrokenPlaywright:
        def __enter__(self):
            raise RuntimeError("browser unavailable")

        def __exit__(self, *_args):
            return False

    playwright = ModuleType("playwright")
    sync_api = ModuleType("playwright.sync_api")
    sync_api.sync_playwright = BrokenPlaywright
    monkeypatch.setitem(sys.modules, "playwright", playwright)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", sync_api)

    result = discover_in_browser(
        start_urls=["https://app.example.test/"],
        hosts=["app.example.test"],
        policy={"default_state": "blocked", "hosts": [{"value": "app.example.test", "state": "attackable"}]},
        profiles=[{"label": "admin", "role": "admin", "status": "invalid", "error": "secret file is missing"}],
    )

    assert result["auth_results"] == [
        {"label": "admin", "role": "admin", "status": "invalid_profile", "reason": "secret file is missing", "pages_mapped": 0}
    ]
    assert "auth:admin:invalid_profile" in result["target_profile"]["coverage_gaps"]
