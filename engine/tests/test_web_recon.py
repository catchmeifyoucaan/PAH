import json
import subprocess
from io import BytesIO
from pathlib import Path
from threading import Event
from urllib.parse import urlsplit

from open_kritt_engine.recon import (
    _crawl_start_urls,
    _run_with_jsonl_progress,
    parse_katana_jsonl,
    product_hypotheses,
    run_recon,
    scope_targets,
    wildcard_scope_roots,
)
from open_kritt_engine.web_discovery import fingerprint_page


def test_product_hypotheses_use_matching_application_fingerprints_not_shared_infrastructure():
    hypotheses = product_hypotheses(
        [
            {
                "value": "app.example.test",
                "tech": ["React", "Node.js", "Cloudflare", "HSTS"],
            },
            {
                "value": "api.example.test",
                "tech": ["Node.js", "React", "Amazon CloudFront", "HSTS"],
            },
            {"value": "static.example.test", "tech": ["Cloudflare", "HSTS"]},
        ]
    )

    assert hypotheses == [
        {
            "id": "node.js|react",
            "technologies": ["Node.js", "React"],
            "hosts": ["api.example.test", "app.example.test"],
            "state": "inferred",
            "confidence": 0.72,
            "basis": "matching per-host technology fingerprints; product relationship is not confirmed",
        }
    ]


def test_product_hypotheses_do_not_infer_a_product_from_one_host_or_infrastructure_only():
    assert (
        product_hypotheses(
            [
                {"value": "app.example.test", "tech": ["React", "Cloudflare"]},
                {"value": "www.example.test", "tech": ["Cloudflare", "HSTS"]},
            ]
        )
        == []
    )


def test_parse_katana_jsonl_preserves_response_status_codes():
    rows = parse_katana_jsonl(
        [
            json.dumps({"url": "https://app.example.test/", "status_code": 200}),
            json.dumps(
                {
                    "request": {"url": "https://app.example.test/private"},
                    "response": {"status_code": 403},
                }
            ),
            "not-json",
        ]
    )

    assert [(row["url"], row["status"]) for row in rows] == [
        ("https://app.example.test/", 200),
        ("https://app.example.test/private", 403),
    ]


def test_katana_jsonl_progress_is_forwarded_before_runner_finishes(tmp_path):
    output_path = tmp_path / "crawl.jsonl"
    first_row_written = Event()
    callback_seen = Event()
    emitted = []

    def runner(argv, *, cwd, **_kwargs):
        output_path.write_text(json.dumps({"url": "https://app.example.test/first"}) + "\n", encoding="utf-8")
        first_row_written.set()
        assert callback_seen.wait(timeout=3), "the route callback must run before the tool exits"
        with output_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"url": "https://app.example.test/second"}) + "\n")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def on_lines(lines):
        assert first_row_written.is_set()
        emitted.extend(lines)
        callback_seen.set()

    completed = _run_with_jsonl_progress(
        runner,
        output_path=output_path,
        on_lines=on_lines,
        argv=["katana"],
        cwd=str(tmp_path),
        env=None,
        timeout=5,
    )

    assert completed.returncode == 0
    assert [json.loads(line)["url"] for line in emitted] == [
        "https://app.example.test/first",
        "https://app.example.test/second",
    ]


def test_katana_response_proves_host_reachability_when_httpx_has_no_observations(tmp_path, monkeypatch):
    policy = {
        "default_state": "blocked",
        "hosts": [{"value": "app.example.test", "state": "attackable"}],
    }
    workspace = tmp_path / "workspace"

    def runner(argv, *, cwd, **_kwargs):
        root = Path(cwd)
        command = argv[0]
        output_flag = "-o" if "-o" in argv else "--o" if "--o" in argv else None
        output = root / argv[argv.index(output_flag) + 1] if output_flag else None
        if output is not None and not output.is_absolute():
            output = root / output
        if command == "httpx":
            output.write_text("", encoding="utf-8")
        elif command == "katana":
            output.write_text(
                json.dumps({"url": "https://app.example.test/", "status_code": 200}) + "\n",
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    def browser(**_kwargs):
        return {
            "endpoints": [],
            "target_profile": {
                "technologies": [],
                "auth_flows": [],
                "workflow_hints": ["general_web"],
                "pages_checked": [],
                "auth_results": [],
                "auth_origins": [],
                "coverage_gaps": [],
            },
            "auth_headers": {},
            "errors": [],
        }

    monkeypatch.setattr("open_kritt_engine.recon._tool", lambda name, env=None: f"/usr/bin/{name}")
    monkeypatch.setattr("open_kritt_engine.recon._crawl_start_urls", lambda **_kwargs: [])
    monkeypatch.setattr("open_kritt_engine.recon.discover_in_browser", browser)

    result = run_recon(
        workspace_dir=workspace,
        scan={
            "target_kind": "web_app",
            "target_spec": {
                "entries": ["app.example.test"],
                "start_urls": ["https://app.example.test/"],
            },
        },
        policy=policy,
        env={},
        runner=runner,
    )

    reachability = result.target_profile["phase_outcomes"]["reachability"]
    assert result.target_profile["recon"]["tools"]["httpx"]["state"] == "no_observations"
    assert reachability["state"] == "complete"
    assert reachability["hosts_checked"] == 1
    assert reachability["status_codes"] == [200]
    assert "reachability:no_http_response_recorded" not in result.target_profile["coverage_gaps"]


def test_detected_login_without_identity_is_a_required_coverage_gap(tmp_path, monkeypatch):
    url = "https://app.example.test/"
    policy = {
        "default_state": "blocked",
        "hosts": [{"value": "app.example.test", "state": "attackable"}],
    }

    def crawl(*, profile_rows, **_kwargs):
        profile_rows.append(
            fingerprint_page(
                url=url,
                status=200,
                headers={},
                html='<form action="/session" method="post"><input type="password" name="password"></form>',
            )
        )
        return [{"url": url, "path": "/", "method": "GET", "params": [], "source": "crawl"}]

    def browser(**_kwargs):
        return {
            "endpoints": [{"url": url, "method": "GET", "auth_profile": "none", "source": "browser"}],
            "target_profile": {
                "technologies": [],
                "auth_flows": [{"type": "browser_login", "url": url}],
                "workflow_hints": ["general_web"],
                "pages_checked": [{"url": url, "status": 200}],
                "auth_results": [],
                "auth_origins": [],
                "coverage_gaps": [],
            },
            "auth_headers": {},
            "errors": [],
        }

    monkeypatch.setattr("open_kritt_engine.recon._tool", lambda _name, env=None: None)
    monkeypatch.setattr("open_kritt_engine.recon._crawl_start_urls", crawl)
    monkeypatch.setattr("open_kritt_engine.recon.discover_in_browser", browser)
    phases = {}

    result = run_recon(
        workspace_dir=tmp_path / "workspace",
        scan={
            "target_kind": "web_app",
            "target_spec": {"entries": ["app.example.test"], "start_urls": [url]},
        },
        policy=policy,
        env={},
        phase_callback=lambda phase, outcome: phases.update({phase: outcome}),
    )

    assert "authentication_profiles_not_configured" in result.target_profile["coverage_gaps"]
    assert result.target_profile["phase_outcomes"]["authentication"]["state"] == "required"
    assert phases["authentication"]["state"] == "required"


def test_recon_emits_in_scope_routes_incrementally_with_source_and_identity_provenance(tmp_path, monkeypatch):
    root_url = "https://app.example.test/"
    browser_url = "https://app.example.test/account/settings"
    policy = {
        "default_state": "blocked",
        "hosts": [{"value": "app.example.test", "state": "attackable"}],
    }
    emitted = []
    browser_calls = []

    def crawl(*, profile_rows, **_kwargs):
        profile_rows.append(
            fingerprint_page(url=root_url, status=200, headers={}, html="<html><title>Fixture</title></html>")
        )
        return [
            {"url": root_url, "method": "GET", "source": "crawl"},
            {
                "url": "https://app.example.test/api/profile?id=",
                "method": "GET",
                "params": ["id"],
                "source": "crawl",
            },
        ]

    def browser(**kwargs):
        browser_calls.append(kwargs)
        return {
            "endpoints": [
                {
                    "url": browser_url,
                    "method": "GET",
                    "source": "browser",
                    "auth_profiles": ["test-member"],
                }
            ],
            "target_profile": {
                "technologies": [],
                "auth_flows": [],
                "workflow_hints": ["general_web"],
                "pages_checked": [{"url": root_url, "status": 200}],
                "auth_results": [],
                "auth_origins": [],
                "coverage_gaps": [],
            },
            "auth_headers": {},
            "errors": [],
        }

    monkeypatch.setattr("open_kritt_engine.recon._tool", lambda _name, env=None: None)
    monkeypatch.setattr("open_kritt_engine.recon._crawl_start_urls", crawl)
    monkeypatch.setattr("open_kritt_engine.recon.discover_in_browser", browser)
    phase_updates = []

    result = run_recon(
        workspace_dir=tmp_path / "workspace",
        scan={
            "target_kind": "web_app",
            "target_spec": {
                "entries": ["app.example.test"],
                "start_urls": [root_url],
                "context_endpoints": [
                    {
                        "url": "https://app.example.test/api/spec-only",
                        "method": "GET",
                        "source": "api_spec",
                    }
                ],
                "controlled_test_objects": [{"url": browser_url, "owner_label": "test-member"}],
                "program_rules": "fixture program rules",
                "prior_findings": [{"title": "known fixture issue"}],
            },
        },
        policy=policy,
        env={},
        auth_profiles=[{"label": "test-member", "role": "member"}],
        phase_callback=lambda phase, outcome: phase_updates.append((phase, outcome)),
        surface_callback=lambda stage, targets, endpoints: emitted.append((stage, targets, endpoints)),
    )

    authorization = next(outcome for phase, outcome in phase_updates if phase == "authorization_and_prior_knowledge")
    assert authorization["attackable_hosts"] == 1
    assert authorization["identities"] == 1
    assert authorization["controlled_objects"] == 1
    assert authorization["program_rules"] == "supplied"
    assert authorization["prior_findings"] == 1

    stages = {stage for stage, _targets, _endpoints in emitted}
    assert "target_intake" in stages
    assert "fallback_crawl" in stages
    assert "browser_observation" in stages
    initial_routes = next(endpoints for stage, _targets, endpoints in emitted if stage == "target_intake")
    assert any(row["url"] == "https://app.example.test/api/spec-only" for row in initial_routes)
    fallback_routes = next(endpoints for stage, _targets, endpoints in emitted if stage == "fallback_crawl")
    assert any(row["url"] == "https://app.example.test/api/profile?id=" for row in fallback_routes)
    browser_routes = next(endpoints for stage, _targets, endpoints in emitted if stage == "browser_observation")
    assert any(row["url"] == browser_url and row["auth_profiles"] == ["test-member"] for row in browser_routes), (
        browser_routes
    )
    assert browser_calls
    assert all(
        url not in {"https://app.example.test/api/profile?id=", "https://app.example.test/api/spec-only"}
        for call in browser_calls
        for url in call["start_urls"]
    )
    assert all(row["host"] == "app.example.test" for _stage, _targets, endpoints in emitted for row in endpoints)
    assert {row["url"] for row in result.endpoints} >= {
        root_url,
        browser_url,
        "https://app.example.test/api/spec-only",
    }


def test_fallback_crawl_follows_in_scope_source_map_and_records_bundle_provenance(monkeypatch):
    root_url = "https://app.example.test/"
    bundle_url = "https://app.example.test/static/app.js"
    source_map_url = f"{bundle_url}.map"
    bodies = {
        root_url: ('<html><script src="/static/app.js"></script></html>', "text/html"),
        bundle_url: ('const endpoint = "/api/from-bundle"; //# sourceMappingURL=app.js.map', "text/javascript"),
        source_map_url: (
            json.dumps(
                {
                    "version": 3,
                    "sources": ["src/app.ts"],
                    "sourcesContent": ["fetch('/api/from-source-map')"],
                }
            ),
            "application/json",
        ),
    }

    class Response:
        status = 200

        def __init__(self, body, content_type):
            self._body = BytesIO(body.encode("utf-8"))
            self.headers = {"Content-Type": content_type}

        def read(self, size):
            return self._body.read(size)

        def close(self):
            self._body.close()

    class Opener:
        def open(self, request, timeout):
            assert timeout > 0
            body, content_type = bodies[request.full_url]
            return Response(body, content_type)

    monkeypatch.setattr("open_kritt_engine.recon.build_opener", lambda *_args: Opener())
    javascript_assets = []
    diagnostics = []
    observed_routes = []
    rows = _crawl_start_urls(
        start_urls=[root_url],
        hosts=["app.example.test"],
        policy={
            "rate_limit_rps": 5,
            "default_state": "blocked",
            "hosts": [{"value": "app.example.test", "state": "attackable"}],
        },
        env={"HTTPS_PROXY": "http://scope-proxy:8080"},
        javascript_assets=javascript_assets,
        crawl_diagnostics=diagnostics,
        surface_callback=lambda stage, emitted: observed_routes.append((stage, emitted)),
        follow_discovered_pages=False,
        fetch_script_assets=True,
    )

    routes = {row["url"]: row for row in rows}
    assert routes["https://app.example.test/api/from-bundle"]["source"] == "javascript"
    assert routes["https://app.example.test/api/from-source-map"]["source"] == "javascript"
    assert {row["url"] for row in javascript_assets} == {bundle_url, source_map_url}
    assert any(row.get("is_source_map") and row.get("state") == "complete" for row in javascript_assets)
    assert all(row.get("sha256") for row in javascript_assets if row.get("state") == "complete")
    bundle_asset = next(row for row in javascript_assets if row["url"] == bundle_url)
    map_asset = next(row for row in javascript_assets if row["url"] == source_map_url)
    assert bundle_asset["route_references"] == ["https://app.example.test/api/from-bundle"]
    assert map_asset["route_references"] == ["https://app.example.test/api/from-source-map"]
    assert bundle_asset["route_reference_count"] == map_asset["route_reference_count"] == 1
    assert any(
        stage == "javascript_analysis"
        and any(row["url"] == "https://app.example.test/api/from-source-map" for row in emitted)
        for stage, emitted in observed_routes
    )
    assert not diagnostics


def test_client_inventory_records_manifests_dynamic_assets_request_methods_and_static_leads(monkeypatch):
    root_url = "https://app.example.test/"
    manifest_url = "https://app.example.test/site.webmanifest"
    main_url = "https://app.example.test/assets/main.js"
    preload_url = "https://app.example.test/assets/preload.js"
    chunk_url = "https://app.example.test/assets/chunks/lazy.js"
    worker_url = "https://app.example.test/assets/worker.js"
    bodies = {
        root_url: (
            '<html><link rel="manifest" href="/site.webmanifest">'
            '<link rel="modulepreload" href="/assets/preload.js">'
            '<script src="/assets/main.js"></script></html>',
            "text/html",
        ),
        manifest_url: (json.dumps({"start_url": "/app", "scope": "/"}), "application/manifest+json"),
        main_url: (
            "fetch('/api/orders?orderId=secret', {method: 'POST', body: "
            "JSON.stringify({amount: 50, orderId: 'private'})}); "
            "axios.get('/api/profile?userId=secret'); import('./chunks/lazy.js'); "
            "new Worker(new URL('./worker.js', import.meta.url)); "
            "new WebSocket('wss://app.example.test/events?token=secret'); "
            "const q=location.search; document.body.innerHTML=q; "
            "fetch('https://metrics.thirdparty.test/collect');",
            "text/javascript",
        ),
        preload_url: ("export const preload = true;", "text/javascript"),
        chunk_url: ("fetch('/api/lazy?recordId=secret');", "text/javascript"),
        worker_url: ("self.addEventListener('message', () => {});", "text/javascript"),
    }

    class Response:
        status = 200

        def __init__(self, body, content_type):
            self._body = BytesIO(body.encode("utf-8"))
            self.headers = {"Content-Type": content_type}

        def read(self, size):
            return self._body.read(size)

        def close(self):
            self._body.close()

    class Opener:
        def open(self, request, timeout):
            assert timeout > 0
            body, content_type = bodies[request.full_url]
            return Response(body, content_type)

    monkeypatch.setattr("open_kritt_engine.recon.build_opener", lambda *_args: Opener())
    monkeypatch.setattr("open_kritt_engine.recon.time.sleep", lambda *_args: None)
    assets = []
    callback_assets = []
    rows = _crawl_start_urls(
        start_urls=[root_url],
        hosts=["app.example.test"],
        policy={
            "rate_limit_rps": 20,
            "allow_destructive": True,
            "default_state": "blocked",
            "hosts": [{"value": "app.example.test", "state": "attackable"}],
        },
        env={"HTTPS_PROXY": "http://scope-proxy:8080"},
        javascript_assets=assets,
        javascript_asset_callback=callback_assets.append,
        follow_discovered_pages=True,
        fetch_script_assets=True,
    )

    route_rows = {(row["method"], row["url"]): row for row in rows}
    assert ("POST", "https://app.example.test/api/orders?orderId=") in route_rows
    assert set(route_rows[("POST", "https://app.example.test/api/orders?orderId=")]["body_params"]) == {
        "amount",
        "orderId",
    }
    assert ("GET", "https://app.example.test/api/profile?userId=") in route_rows
    assert ("GET", "https://app.example.test/api/lazy?recordId=") in route_rows
    assert ("GET", "https://app.example.test/app") in route_rows
    assert ("GET", "https://app.example.test/") in route_rows
    assert all("secret" not in json.dumps(row) for row in rows)

    by_url = {row["url"]: row for row in assets}
    assert {main_url, preload_url, chunk_url, worker_url, manifest_url} <= set(by_url)
    main = by_url[main_url]
    assert main["analysis_version"] == 2
    assert main["state"] == "complete"
    assert {"location.search"} <= set(main["client_sources"])
    assert {"innerHTML"} <= set(main["client_sinks"])
    assert "https://metrics.thirdparty.test" in main["external_origins"]
    assert main["protocol_references"] == [
        {
            "url": "wss://app.example.test/events?token=",
            "protocol": "wss",
            "state": "static_reference",
        }
    ]
    assert {"https://app.example.test/assets/chunks/lazy.js", "https://app.example.test/assets/worker.js"} <= {
        reference["url"] for reference in main["asset_references"]
    }
    assert by_url[manifest_url]["asset_kind"] == "web_manifest"
    assert by_url[manifest_url]["route_references"] == ["https://app.example.test/app"]
    assert by_url[manifest_url]["scope"] == "https://app.example.test/"
    assert callback_assets == assets


def test_fallback_crawl_samples_repeated_routes_and_records_deferred_pages(monkeypatch):
    class Response:
        status = 200
        headers = {"Content-Type": "text/html; charset=utf-8"}

        def __init__(self, body):
            self._body = BytesIO(body.encode("utf-8"))

        def read(self, size):
            return self._body.read(size)

        def close(self):
            self._body.close()

    class Opener:
        def open(self, request, timeout):
            assert timeout > 0
            path = request.full_url.removeprefix("https://app.example.test")
            current = int(path.strip("/") or "0")
            body = f'<a href="/{current + 1}">next</a>' if current < 8 else "<html>last</html>"
            return Response(f"<html>{body}</html>")

    monkeypatch.setattr("open_kritt_engine.recon.build_opener", lambda *_args: Opener())
    monkeypatch.setattr("open_kritt_engine.recon.time.sleep", lambda *_args: None)
    observations = []
    diagnostics = []
    rows = _crawl_start_urls(
        start_urls=["https://app.example.test/"],
        hosts=["app.example.test"],
        policy={
            "rate_limit_rps": 5,
            "default_state": "blocked",
            "hosts": [{"value": "app.example.test", "state": "attackable"}],
        },
        env={"HTTPS_PROXY": "http://scope-proxy:8080"},
        surface_callback=lambda stage, emitted: observations.append((stage, emitted)),
        crawl_diagnostics=diagnostics,
        follow_discovered_pages=True,
    )

    urls = {row["url"] for row in rows}
    assert {f"https://app.example.test/{index}" for index in range(1, 4)} <= urls
    assert "https://app.example.test/4" not in urls
    assert any(item.get("kind") == "recon_deferred" and item.get("deferred_pages") == 1 for item in diagnostics)
    assert any(stage == "fallback_crawl" and emitted for stage, emitted in observations)


def test_fallback_crawl_deduplicates_unbounded_cursor_values_without_dropping_route(monkeypatch):
    requested = []

    class Response:
        status = 200
        headers = {"Content-Type": "text/html"}

        def __init__(self, body):
            self._body = BytesIO(body.encode("utf-8"))

        def read(self, size):
            return self._body.read(size)

        def close(self):
            self._body.close()

    class Opener:
        def open(self, request, timeout):
            requested.append(request.full_url)
            if "cursor=" in request.full_url:
                query = urlsplit(request.full_url).query
                cursor = int(query.split("=", 1)[1])
                return Response(f'<a href="/page?cursor={cursor + 1}">next</a>')
            return Response('<a href="/page?cursor=1">first</a>')

    monkeypatch.setattr("open_kritt_engine.recon.build_opener", lambda *_args: Opener())
    monkeypatch.setattr("open_kritt_engine.recon.time.sleep", lambda *_args: None)
    rows = _crawl_start_urls(
        start_urls=["https://app.example.test/"],
        hosts=["app.example.test"],
        policy={
            "rate_limit_rps": 5,
            "default_state": "blocked",
            "hosts": [{"value": "app.example.test", "state": "attackable"}],
        },
        env={"HTTPS_PROXY": "http://scope-proxy:8080"},
        follow_discovered_pages=True,
    )

    assert requested == ["https://app.example.test/", "https://app.example.test/page?cursor=1"]
    assert any(row["url"] == "https://app.example.test/page?cursor=" for row in rows)


def test_scope_targets_expand_only_authorized_wildcards():
    policy = {
        "default_state": "blocked",
        "hosts": [
            {"value": "example.test", "state": "attackable"},
            {"value": "*.example.test", "state": "attackable"},
        ],
    }
    scan = {"target_spec": {"entries": ["example.test"]}}

    assert scope_targets(scan, policy) == ["example.test"]
    assert wildcard_scope_roots(policy) == ["example.test"]
    assert scope_targets({"target_spec": {"entries": ["*.example.test"]}}, {"hosts": policy["hosts"][1:]}) == []
    assert wildcard_scope_roots({"hosts": [{"value": "example.test", "state": "attackable"}]}) == []


def test_wildcard_hosts_are_enumerated_and_only_in_scope_hosts_are_probed(tmp_path, monkeypatch):
    policy = {
        "default_state": "blocked",
        "hosts": [{"value": "*.example.test", "state": "attackable"}],
    }
    workspace = tmp_path / "workspace"
    observed_hosts = {}
    observed_env = {}
    emitted = []
    crawl_calls = []

    def runner(argv, *, cwd, **_kwargs):
        root = Path(cwd)
        command = argv[0]
        observed_env[command] = _kwargs["env"]
        if command == "subfinder":
            roots_path = root / argv[argv.index("-dL") + 1]
            assert roots_path.read_text(encoding="utf-8").splitlines() == ["example.test"]
            assert "-all" in argv
            (root / argv[argv.index("-o") + 1]).write_text(
                "api.example.test\noutside.attacker.test\n", encoding="utf-8"
            )
        elif command in {"dnsx", "httpx"}:
            host_lines = (root / argv[argv.index("-l") + 1]).read_text(encoding="utf-8").splitlines()
            observed_hosts[command] = host_lines
            assert "outside.attacker.test" not in host_lines
            if command == "httpx":
                output = root / argv[argv.index("-o") + 1]
                output.write_text(
                    "".join(
                        json.dumps({"url": f"https://{host}/", "status_code": 200, "tech": ["fixture"]}) + "\n"
                        for host in host_lines
                    ),
                    encoding="utf-8",
                )
        elif command == "katana":
            (root / argv[argv.index("-o") + 1]).write_text("", encoding="utf-8")
        stdout = "www.example.test\n" if command == "subfinder" else ""
        return subprocess.CompletedProcess(argv, 0, stdout, "")

    def browser(**kwargs):
        urls = kwargs["start_urls"]
        return {
            "endpoints": [{"url": url, "method": "GET", "source": "browser"} for url in urls],
            "target_profile": {
                "technologies": [],
                "auth_flows": [],
                "workflow_hints": ["general_web"],
                "pages_checked": [{"url": url, "status": 200} for url in urls],
                "auth_results": [],
                "auth_origins": [],
                "coverage_gaps": [],
            },
            "auth_headers": {},
            "errors": [],
        }

    monkeypatch.setattr("open_kritt_engine.recon._tool", lambda name, env=None: f"/usr/bin/{name}")

    def crawl(**kwargs):
        crawl_calls.append(kwargs)
        return []

    monkeypatch.setattr("open_kritt_engine.recon._crawl_start_urls", crawl)
    monkeypatch.setattr("open_kritt_engine.recon.discover_in_browser", browser)

    result = run_recon(
        workspace_dir=workspace,
        scan={"target_kind": "domain", "target_spec": {"entries": ["*.example.test"], "start_urls": []}},
        policy=policy,
        env={"PATH": "/usr/local/bin", "HTTPS_PROXY": "http://scope-proxy:8080"},
        runner=runner,
        surface_callback=lambda stage, targets, endpoints: emitted.append((stage, targets, endpoints)),
    )

    targets = {row["value"]: row["state"] for row in result.targets}
    assert targets == {"api.example.test": "attackable", "www.example.test": "attackable"}
    assert observed_hosts["httpx"] == ["api.example.test", "www.example.test"]
    assert "HTTPS_PROXY" not in observed_env["subfinder"]
    assert observed_env["httpx"]["HTTPS_PROXY"] == "http://scope-proxy:8080"
    assert all("outside.attacker.test" not in row["url"] for row in result.endpoints)
    assert result.target_profile["phase_outcomes"]["subdomain_enumeration"]["state"] == "complete"
    assert result.target_profile["phase_outcomes"]["subdomain_enumeration"]["discovered_in_scope"] == 2
    subfinder = result.target_profile["recon"]["tools"]["subfinder"]
    assert subfinder["output_file_lines"] == 2
    assert subfinder["stdout_lines"] == 1
    assert subfinder["parsed_hosts"] == 3
    assert subfinder["accepted_in_scope_hosts"] == 2
    assert len(subfinder["attempts"]) == 1
    subdomain_routes = [
        endpoint for stage, _targets, endpoints in emitted if stage == "subdomain_enumeration" for endpoint in endpoints
    ]
    assert {row["url"] for row in subdomain_routes} == {
        "https://api.example.test/",
        "https://www.example.test/",
    }
    assert crawl_calls and crawl_calls[0]["hosts"] == ["api.example.test", "www.example.test"]
    assert crawl_calls[0]["follow_discovered_pages"] is True


def test_empty_wildcard_result_gets_one_bounded_retry_and_stays_incomplete(tmp_path, monkeypatch):
    calls = 0

    def runner(argv, *, cwd, **_kwargs):
        nonlocal calls
        command = argv[0]
        if command == "subfinder":
            calls += 1
            Path(cwd, argv[argv.index("-o") + 1]).write_text("", encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr("open_kritt_engine.recon._tool", lambda name, env=None: f"/usr/bin/{name}")
    monkeypatch.setattr("open_kritt_engine.recon._crawl_start_urls", lambda **_kwargs: [])
    monkeypatch.setattr(
        "open_kritt_engine.recon.discover_in_browser",
        lambda **_kwargs: {
            "endpoints": [],
            "target_profile": {"technologies": [], "auth_flows": [], "workflow_hints": [], "coverage_gaps": []},
            "auth_headers": {},
            "errors": [],
        },
    )
    result = run_recon(
        workspace_dir=tmp_path / "workspace",
        scan={"target_kind": "domain", "target_spec": {"entries": ["*.example.test"], "start_urls": []}},
        policy={"default_state": "blocked", "hosts": [{"value": "*.example.test", "state": "attackable"}]},
        env={},
        runner=runner,
    )

    subfinder = result.target_profile["recon"]["tools"]["subfinder"]
    assert calls == 2
    assert len(subfinder["attempts"]) == 2
    assert subfinder["accepted_in_scope_hosts"] == 0
    assert result.target_profile["phase_outcomes"]["subdomain_enumeration"]["state"] == "incomplete"


def test_missing_wildcard_enumerator_is_reported_as_a_coverage_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "open_kritt_engine.recon._tool",
        lambda name, env=None: None if name == "subfinder" else f"/usr/bin/{name}",
    )
    result = run_recon(
        workspace_dir=tmp_path / "workspace",
        scan={"target_kind": "domain", "target_spec": {"entries": ["*.example.test"], "start_urls": []}},
        policy={"default_state": "blocked", "hosts": [{"value": "*.example.test", "state": "attackable"}]},
        env={},
        runner=lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "", ""),
    )

    assert result.target_profile["phase_outcomes"]["subdomain_enumeration"]["state"] in {"failed", "incomplete"}
    assert any(gap.startswith("wildcard_enumeration_incomplete:") for gap in result.target_profile["coverage_gaps"])
