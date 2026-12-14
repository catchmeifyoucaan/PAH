#!/usr/bin/env python3
"""Run the offline Web2 planner and deterministic-validator fixture benchmark.

All HTTP requests are mapped to a temporary 127.0.0.1 server. The fixture
manifest contains synthetic target data and never sends traffic to its fake
hostnames or any external system.
"""

from __future__ import annotations

import http.client
import json
import sys
import threading
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from open_kritt_engine.web_campaign import plan_tasks  # noqa: E402
from open_kritt_engine.web_validators import validate_finding  # noqa: E402

FIXTURE_PATH = ROOT / "scripts" / "fixtures" / "web2-authorized-surface.v1.json"


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "OpenKrittFixture/1"

    def log_message(self, *_args):
        return

    def _send(self, status: int, body: str, headers: dict[str, str] | None = None):
        payload = body.encode("utf-8")
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        path = urlsplit(self.path).path
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8", "replace")
        if path == "/login":
            try:
                credentials = json.loads(body)
            except json.JSONDecodeError:
                credentials = {}
            identities = {
                ("fixture-member", "fixture-member-password"): "member",
                ("fixture-admin", "fixture-admin-password"): "admin",
            }
            role = identities.get((credentials.get("username"), credentials.get("password")))
            if not role:
                return self._send(401, '{"error":"invalid credentials"}', {"Content-Type": "application/json"})
            return self._send(200, '{"authenticated":true}', {
                "Content-Type": "application/json",
                "Set-Cookie": f"fixture_session={role}; HttpOnly; SameSite=Lax",
            })
        if path == "/api/orders/checkout":
            return self._send(200, '{"state":"fixture-order-accepted"}', {"Content-Type": "application/json"})
        return self._send(404, "not found")

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/go":
            destination = query.get("next", ["/"])[0]
            if destination.startswith("https://"):
                return self._send(302, "", {"Location": destination})
            return self._send(200, f"redirecting to {destination}")
        if parsed.path == "/search":
            value = query.get("q", [""])[0]
            if "'1'='1" in value:
                return self._send(200, "T" * 160)
            if "'1'='2" in value:
                return self._send(200, "F" * 10)
            return self._send(200, value)
        if parsed.path == "/files":
            if "../../../../etc/passwd" in query.get("path", [""])[0]:
                return self._send(200, "root:x:0:0:fixture:/root:/bin/bash\n")
            return self._send(404, "fixture file missing")
        if parsed.path == "/api/users/42":
            return self._send(200, '{"id":"fixture-owned-42","name":"Synthetic User"}', {"Content-Type": "application/json"})
        if parsed.path == "/api/admin/reports":
            if self.headers.get("X-Test-Role") != "admin":
                return self._send(403, '{"error":"forbidden"}', {"Content-Type": "application/json"})
            return self._send(200, '{"report":"synthetic admin fixture"}', {"Content-Type": "application/json"})
        if parsed.path == "/api/me":
            cookie = self.headers.get("Cookie", "")
            if "fixture_session=" not in cookie:
                return self._send(401, '{"error":"not authenticated"}', {"Content-Type": "application/json"})
            role = cookie.split("fixture_session=", 1)[1].split(";", 1)[0]
            return self._send(200, json.dumps({"role": role}), {"Content-Type": "application/json"})
        if parsed.path == "/app/settings":
            return self._send(200, "<main>fixture SPA route</main>", {"Content-Type": "text/html"})
        return self._send(404, "not found")


def fixture_fetch(port: int):
    def fetch(url: str, *, method: str = "GET", follow: bool = True, headers=None, body=None, **_kwargs):
        parsed = urlsplit(url)
        path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        request_headers = {"Host": parsed.netloc, **(headers or {})}
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            payload = response.read(200_000).decode("utf-8", "replace")
            return {"status": response.status, "headers": dict(response.getheaders()), "body": payload, "url": url}
        finally:
            connection.close()

    return fetch


def run_auth_flow(fetch, host: str) -> dict:
    login = fetch(
        f"http://{host}/login",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "fixture-member", "password": "fixture-member-password"}),
    )
    cookie = next((value for key, value in login["headers"].items() if key.lower() == "set-cookie"), "")
    authenticated = fetch(f"http://{host}/api/me", headers={"Cookie": cookie.split(";", 1)[0]}) if cookie else {"status": 0}
    anonymous = fetch(f"http://{host}/api/me")
    admin_login = fetch(
        f"http://{host}/login",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "fixture-admin", "password": "fixture-admin-password"}),
    )
    member_admin_route = fetch(f"http://{host}/api/admin/reports", headers={"X-Test-Role": "member"})
    admin_admin_route = fetch(f"http://{host}/api/admin/reports", headers={"X-Test-Role": "admin"})
    return {
        "loginSucceeded": login["status"] == 200,
        "adminLoginSucceeded": admin_login["status"] == 200,
        "authenticatedRouteSucceeded": authenticated["status"] == 200,
        "anonymousRouteDenied": anonymous["status"] == 401,
        "memberDeniedAdminFunction": member_admin_route["status"] == 403,
        "adminAllowedAdminFunction": admin_admin_route["status"] == 200,
        "testedRoles": ["member", "admin"],
        "limitation": "This measures the fixture application's cookie flow, not Open·kritt's browser-login or mailbox integration.",
    }


def main() -> int:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    tasks = plan_tasks(fixture)
    attackable = {int(target["id"]) for target in fixture["targets"] if target["state"] == "attackable"}
    attackable_endpoints = [endpoint for endpoint in fixture["endpoints"] if endpoint["target_id"] in attackable]
    planned_endpoint_ids = {task["endpoint_id"] for task in tasks}
    role_pairs_expected = {
        (int(endpoint["id"]), role)
        for endpoint in attackable_endpoints
        for role in endpoint.get("auth_profiles", [])
    }
    role_pairs_planned = {(task["endpoint_id"], task["auth_profile"]) for task in tasks}
    expected_classes = {
        (int(endpoint["id"]), vuln_class)
        for endpoint in attackable_endpoints
        for vuln_class in endpoint.get("expected_classes", [])
    }
    planned_classes = {(task["endpoint_id"], task["vuln_class"]) for task in tasks}
    scope_leaks = [task for task in tasks if task["target_id"] not in attackable]
    profile_status = {profile["label"]: profile["status"] for profile in fixture["auth_profiles"]}
    incomplete_auth = [
        profile["label"] for profile in fixture["auth_profiles"] if profile["status"] != "ready"
    ]
    incomplete_auth.extend(
        f"endpoint:{endpoint['id']}"
        for endpoint in attackable_endpoints
        if endpoint.get("auth_required") and not endpoint.get("auth_profiles")
    )
    incomplete_auth = sorted(set(incomplete_auth))

    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    fetch = fixture_fetch(server.server_address[1])
    validator_results = []
    try:
        auth_flow = run_auth_flow(fetch, "app.fixture.test")
        for case in fixture["validator_cases"]:
            finding = {
                "title": case["id"],
                "url": case["url"],
                "method": "GET",
                "parameter": case["parameter"],
                "confidence": "unverified",
            }
            kwargs = {"fetch": fetch}
            if case["vuln_class"] == "access_control":
                kwargs["auth_headers"] = {"X-Test-Role": "member"}
                kwargs["secondary_auth_headers"] = {"X-Test-Role": "admin"}
                kwargs["controlled_object"] = {
                    "url": case["url"],
                    "responseMarker": "fixture-owned-42",
                    "propertyName": "id",
                    "ownerLabel": "member",
                    "attackerLabel": "admin",
                }
            first = validate_finding(finding.copy(), {"vuln_class": case["vuln_class"]}, fixture["scope_policy"], **kwargs)
            second = validate_finding(finding.copy(), {"vuln_class": case["vuln_class"]}, fixture["scope_policy"], **kwargs)
            validator_results.append({
                "id": case["id"],
                "expected": case["expected"],
                "first": first.status,
                "second": second.status,
                "expectedMatch": first.status == case["expected"],
                "verdictReplayMatch": first.status == second.status,
                "confirmed": first.confirmed,
            })
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    positives = [item for item in validator_results if item["id"].startswith("positive-")]
    negatives = [item for item in validator_results if not item["id"].startswith("positive-")]
    false_positives = [item for item in negatives if item["confirmed"]]
    report = {
        "benchmark": "Open·kritt synthetic authorized Web2 fixture v1",
        "network": "loopback only (127.0.0.1); fake fixture hostnames are never resolved or contacted externally",
        "planner": {
            "attackableRoutes": len(attackable_endpoints),
            "routesWithPlannedWork": len(planned_endpoint_ids & {int(e["id"]) for e in attackable_endpoints}),
            "routeCoveragePercent": round(100 * len(planned_endpoint_ids & {int(e["id"]) for e in attackable_endpoints}) / max(len(attackable_endpoints), 1), 2),
            "expectedRolePairs": len(role_pairs_expected),
            "plannedExpectedRolePairs": len(role_pairs_expected & role_pairs_planned),
            "roleTaskCoveragePercent": round(100 * len(role_pairs_expected & role_pairs_planned) / max(len(role_pairs_expected), 1), 2),
            "expectedClassPairs": len(expected_classes),
            "plannedExpectedClassPairs": len(expected_classes & planned_classes),
            "expectedClassCoveragePercent": round(100 * len(expected_classes & planned_classes) / max(len(expected_classes), 1), 2),
            "missingExpectedClassPairs": [
                {"endpointId": endpoint_id, "class": vuln_class}
                for endpoint_id, vuln_class in sorted(expected_classes - planned_classes)
            ],
            "outOfScopeTasks": len(scope_leaks),
            "incompleteAuthProfilesOrRoutes": incomplete_auth,
            "configuredProfileStatuses": profile_status,
        },
        "fixtureLogin": auth_flow,
        "deterministicValidators": {
            "knownPositiveCasesConfirmed": f"{sum(item['confirmed'] for item in positives)}/{len(positives)}",
            "knownNegativeConfirmedAsFindings": f"{len(false_positives)}/{len(negatives)}",
            "negativeControlCases": len(negatives),
            "verdictReplayAgreementPercent": round(100 * sum(item["verdictReplayMatch"] for item in validator_results) / max(len(validator_results), 1), 2),
            "cases": validator_results,
            "limits": [
                "This is a synthetic fixture run, not a production-target scan.",
                "Replay agreement compares validator verdicts on repeat runs; it does not prove byte-identical response replay.",
                "Browser execution, OTP/mailbox, SSO, and business-logic validators are not exercised here.",
            ],
        },
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not scope_leaks and all(item["expectedMatch"] for item in validator_results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
