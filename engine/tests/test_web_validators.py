import json
import urllib.parse

from open_kritt_engine.web_validators import _with_auth_headers, validate_finding, validate_findings


def policy(host="app.test"):
    return {
        "mode": "standard",
        "default_state": "blocked",
        "hosts": [{"value": host, "state": "attackable"}],
        "protected_urls": [],
    }


def finding(**overrides):
    base = {
        "title": "signal",
        "url": "https://app.test/search?q=1",
        "method": "GET",
        "parameter": "q",
        "confidence": "unverified",
    }
    base.update(overrides)
    return base


def test_open_redirect_is_confirmed_from_a_real_location_header():
    def fetch(url, *, method="GET", follow=True):
        redirect = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["q"][0]
        return {"status": 302, "headers": {"Location": redirect}, "body": "", "url": url}

    outcome = validate_finding(
        finding(url="https://app.test/go?q=/home"), {"vuln_class": "open_redirect"}, policy(), fetch=fetch
    )
    assert outcome.status == "confirmed"
    assert outcome.confidence == "confirmed"
    assert outcome.requests[0]["status"] == 302


def test_reflection_is_only_a_signal():
    def fetch(url, *, method="GET", follow=True):
        return {
            "status": 200,
            "headers": {},
            "body": urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["q"][0],
            "url": url,
        }

    outcome = validate_finding(finding(), {"vuln_class": "xss"}, policy(), fetch=fetch)
    assert outcome.status == "signal"
    assert "browser execution is not verified" in outcome.detail


def test_boolean_differential_is_only_a_signal_without_a_deterministic_oracle():
    def fetch(url, *, method="GET", follow=True):
        value = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["q"][0]
        body = "true-result" * 20 if "'1'='1" in value else "false"
        return {"status": 200, "headers": {}, "body": body, "url": url}

    outcome = validate_finding(finding(), {"vuln_class": "sqli"}, policy(), fetch=fetch)
    assert outcome.status == "signal"
    assert outcome.confidence == "signal"
    assert outcome.requests[0]["sha256"]

    def same(url, *, method="GET", follow=True):
        return {"status": 200, "headers": {}, "body": "constant", "url": url}

    assert validate_finding(finding(), {"vuln_class": "sqli"}, policy(), fetch=same).status == "rejected"


def test_path_traversal_replay_stays_disabled_without_a_controlled_canary():
    def fetch(url, *, method="GET", follow=True):
        return {"status": 200, "headers": {}, "body": "root:x:0:0:root:/root:/bin/bash", "url": url}

    outcome = validate_finding(finding(), {"vuln_class": "path_traversal"}, policy(), fetch=fetch)
    assert outcome.status == "inconclusive"
    assert outcome.requests == []
    assert "automatic traversal replay is disabled" in outcome.detail


def test_out_of_scope_and_unsupported_classes_are_not_guessed():
    def fetch(url, *, method="GET", follow=True):  # pragma: no cover - must not run
        raise AssertionError("out-of-scope requests must not be sent")

    rejected = validate_finding(finding(url="https://other.test/?q=1"), {"vuln_class": "xss"}, policy(), fetch=fetch)
    assert rejected.status == "rejected"

    ssrf = validate_finding(finding(), {"vuln_class": "ssrf"}, policy(), fetch=fetch)
    assert ssrf.status == "inconclusive"

    idor = validate_finding(finding(), {"vuln_class": "idor"}, policy(), fetch=fetch)
    assert idor.status == "inconclusive"


class FakeOast:
    def __init__(self):
        self.token = "tok123"
        self.waited = False

    def register(self):
        return self.token

    def url(self, token):
        return f"http://oast.test/oast/{token}"

    def wait(self, token, timeout=4.0):
        self.waited = True
        assert token == self.token
        return type("Hit", (), {"method": "GET", "path": f"/oast/{token}"})()


def test_ssrf_is_confirmed_only_with_an_out_of_band_callback():
    def fetch(url, *, method="GET", follow=True):
        return {"status": 200, "headers": {}, "body": "queued", "url": url}

    oast = FakeOast()
    outcome = validate_finding(finding(), {"vuln_class": "ssrf"}, policy(), fetch=fetch, oast=oast)
    assert outcome.status == "confirmed"
    assert oast.waited
    assert "called back" in outcome.detail


def test_xss_is_confirmed_only_when_the_browser_executes_it():
    browser_urls = []

    def fetch(url, *, method="GET", follow=True):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        return {"status": 200, "headers": {}, "body": query["q"][0], "url": url}

    def browser(url):
        browser_urls.append(url)
        return True

    reflected = validate_finding(finding(), {"vuln_class": "xss"}, policy(), fetch=fetch, browser=lambda _url: None)
    assert reflected.status == "signal"
    executed = validate_finding(finding(), {"vuln_class": "xss"}, policy(), fetch=fetch, browser=browser)
    assert executed.status == "confirmed"
    assert any("onerror" in urllib.parse.unquote(url) for url in browser_urls)


def test_matching_anonymous_and_authenticated_bodies_are_not_proof_of_access_control():
    def fetch(url, *, method="GET", follow=True, headers=None):
        if headers and headers.get("Cookie"):
            return {"status": 200, "headers": {}, "body": "secret-object", "url": url}
        return {"status": 200, "headers": {}, "body": "secret-object", "url": url}

    outcome = validate_finding(
        finding(),
        {"vuln_class": "access_control"},
        policy(),
        fetch=fetch,
        auth_headers={"Cookie": "session=abc"},
    )
    assert outcome.status == "signal"
    assert "object ownership and intended access policy are unknown" in outcome.detail


def test_matching_role_responses_do_not_confirm_without_the_controlled_marker():
    def fetch(url, *, method="GET", follow=True, headers=None):
        role = (headers or {}).get("X-Role", "anon")
        return {"status": 200, "headers": {}, "body": f"object-42:{role if role == 'admin' else 'member'}", "url": url}

    looked = validate_finding(
        finding(),
        {"vuln_class": "idor"},
        policy(),
        fetch=fetch,
        auth_headers={"X-Role": "admin"},
        secondary_auth_headers={"X-Role": "member"},
    )
    assert looked.status == "inconclusive"

    def identical(url, *, method="GET", follow=True, headers=None):
        return {"status": 200, "headers": {}, "body": "object-42", "url": url}

    confirmed = validate_finding(
        finding(),
        {"vuln_class": "idor"},
        policy(),
        fetch=identical,
        auth_headers={"X-Role": "admin"},
        secondary_auth_headers={"X-Role": "member"},
        controlled_object={
            "url": "https://app.test/search?q=1",
            "responseMarker": "PAH-CANARY-42",
            "ownerLabel": "admin",
            "attackerLabel": "member",
        },
    )
    assert confirmed.status == "inconclusive"


def test_controlled_object_can_confirm_idor_on_a_path_only_route():
    def fetch(url, *, method="GET", follow=True, headers=None):
        return {"status": 200, "headers": {}, "body": '{"marker":"PAH-CANARY-42"}', "url": url}

    outcome = validate_finding(
        finding(url="https://app.test/api/records/fixture-1", parameter=""),
        {"vuln_class": "idor"},
        policy(),
        fetch=fetch,
        auth_headers={"X-Role": "owner"},
        secondary_auth_headers={"X-Role": "other"},
        controlled_object={
            "url": "https://app.test/api/records/fixture-1",
            "responseMarker": "PAH-CANARY-42",
            "ownerLabel": "owner",
            "attackerLabel": "other",
        },
    )
    assert outcome.status == "confirmed"
    assert "operator-supplied marker" in outcome.detail


def test_bopla_requires_the_marker_at_the_configured_property():
    calls = []

    def fetch(url, *, method="GET", follow=True, headers=None):
        calls.append(headers)
        role = (headers or {}).get("X-Role")
        body = '{"profile":{"privateNote":"PAH-CANARY-42"}}'
        if role == "other":
            body = '{"profile":{"privateNote":"redacted"}}'
        return {"status": 200, "headers": {}, "body": body, "url": url}

    outcome = validate_finding(
        finding(url="https://app.test/api/profile/fixture-1", parameter=""),
        {"vuln_class": "broken_object_property_authorization"},
        policy(),
        fetch=fetch,
        auth_headers={"X-Role": "owner"},
        secondary_auth_headers={"X-Role": "other"},
        controlled_object={
            "url": "https://app.test/api/profile/fixture-1",
            "responseMarker": "PAH-CANARY-42",
            "propertyName": "profile.privateNote",
            "ownerLabel": "owner",
            "attackerLabel": "other",
        },
    )
    assert outcome.status == "rejected"
    assert calls == [{"X-Role": "owner"}, {"X-Role": "other"}]


def test_authenticated_non_access_control_validator_uses_the_selected_profile():
    observed = []

    def fetch(url, *, method="GET", follow=True, headers=None):
        observed.append(headers or {})
        value = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["q"][0]
        return {"status": 200, "headers": {}, "body": "true" * (20 if "'1'='1" in value else 1), "url": url}

    outcome = validate_finding(
        finding(),
        {"vuln_class": "sqli"},
        policy(),
        fetch=fetch,
        auth_headers={"Cookie": "session=opaque"},
    )
    assert outcome.status == "signal"
    assert observed and all(headers == {"Cookie": "session=opaque"} for headers in observed)
    assert "opaque" not in json.dumps(outcome.requests)


def test_authenticated_redirects_never_forward_credentials_to_another_origin():
    calls = []

    def fetch(url, *, method="GET", follow=True, headers=None):
        calls.append((url, follow, headers))
        return {
            "status": 302,
            "headers": {"Location": "https://idp.example.test/login"},
            "body": "",
            "url": url,
        }

    result = _with_auth_headers(fetch, {"Authorization": "Bearer opaque"})("https://app.test/start")
    assert result["status"] == 302
    assert len(calls) == 1
    assert calls[0][2] == {"Authorization": "Bearer opaque"}


def test_validate_findings_annotates_and_writes_artifacts(tmp_path):
    def fetch(url, *, method="GET", follow=True):
        return {"status": 200, "headers": {}, "body": "root:x:0:0:root:/root:/bin/bash", "url": url}

    item = finding()
    task = {"id": 42, "vuln_class": "path_traversal", "input": {}}
    validate_findings([item], task, policy(), evidence_dir=tmp_path, fetch=fetch)
    assert item["confidence"] == "unverified"
    assert item["validation"] == "inconclusive"
    artifact_path = item["validation_artifact"]["artifact_path"]
    assert artifact_path
    payload = json.loads(open(artifact_path, encoding="utf-8").read())
    assert payload["captured_at"]
    assert payload["requests"] == []
    assert "automatic traversal replay is disabled" in payload["detail"]
