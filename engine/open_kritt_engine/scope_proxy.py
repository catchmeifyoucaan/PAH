"""Enforcing HTTP/CONNECT proxy for live web targets.

Tools in the scan runner are pointed at this proxy with ``HTTP_PROXY`` and
``HTTPS_PROXY``; anything outside the scan's scope is rejected here and the
decision is appended to ``evidence/scope.jsonl``. HTTPS is tunnelled with
CONNECT, so the host is enforced but the path inside the tunnel is opaque to
the proxy.

Run standalone (the engine starts it this way for each web scan):

    python -m open_kritt_engine.scope_proxy --scope-policy SCOPE.json \
        --log evidence/scope.jsonl --port 0 --port-file proxy.port
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import select
import socket
import sys
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .auth_broker import AuthBrokerServer
from .web_scope import (
    ScopeDecision,
    decide,
    is_control_plane_host,
    load_scope_policy,
    normalize_host,
    scope_hosts,
    scope_state,
)
from .request_budget import RequestBudgetLedger

TESTING_HEADER = "X-Kritt-Testing"
TESTING_HEADER_VALUE = "open-kritt"
HOP_BY_HOP = frozenset(
    {
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


class ScopeLimiter:
    """Enforce host and scan-wide pacing plus an optional total ceiling."""

    def __init__(
        self,
        *,
        max_requests: int | None = None,
        rate_limit_rps: float = 5.0,
        ledger_path: str | Path | None = None,
    ):
        self.max_requests = max_requests
        self.rate_limit_rps = max(0.1, float(rate_limit_rps))
        self.total = 0
        self.exhausted = False
        self.ledger = RequestBudgetLedger(ledger_path) if ledger_path else None
        self._buckets: dict[str, tuple[float, float]] = {}
        self._condition = threading.Condition()

    def check(self, host: str, *, request_guard: Callable[[], bool] | None = None) -> str | None:
        if self.ledger is not None:
            allowed, total, reason = self.ledger.reserve(
                host,
                rate_limit_rps=self.rate_limit_rps,
                max_requests=self.max_requests,
                cancel_check=request_guard,
            )
            self.total = total
            self.exhausted = not allowed and reason == "scan request budget reached"
            return reason

        capacity = max(2.0, self.rate_limit_rps)
        with self._condition:
            while True:
                if request_guard is not None:
                    try:
                        if not request_guard():
                            return "request cancelled"
                    except Exception:
                        return "request cancelled"
                if self.max_requests is not None and self.total >= self.max_requests:
                    self.exhausted = True
                    return "scan request budget reached"
                now = time.monotonic()
                tokens, updated = self._buckets.get(host, (capacity, now))
                tokens = min(capacity, tokens + (now - updated) * self.rate_limit_rps)
                if tokens >= 1:
                    self._buckets[host] = (tokens - 1, now)
                    self.total += 1
                    return None
                self._buckets[host] = (tokens, now)
                self._condition.wait(timeout=min(0.1, (1 - tokens) / self.rate_limit_rps))


class ScopeLog:
    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, entry: dict[str, Any]) -> None:
        if self.path is None:
            return
        line = json.dumps(entry, sort_keys=True) + "\n"
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line)


def _resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({str(info[4][0]) for info in infos})


class ScopeProxyHandler(BaseHTTPRequestHandler):
    server_version = "open-kritt-scope-proxy"
    protocol_version = "HTTP/1.1"

    # configured on the server instance by ScopeProxyServer
    policy: dict[str, Any] = {}
    limiter: ScopeLimiter = ScopeLimiter()
    log: ScopeLog = ScopeLog(None)
    request_guard: Callable[[], bool] | None = None

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # The JSONL evidence log is the record; keep stderr quiet.
        return

    def _record(
        self,
        decision: ScopeDecision,
        *,
        method: str,
        target: str,
        status: int,
        detail: str | None = None,
    ) -> None:
        safe_target = target
        try:
            parts = urlsplit(target)
            if parts.scheme and parts.netloc:
                safe_target = urlunsplit(
                    (
                        parts.scheme,
                        parts.netloc,
                        parts.path,
                        urlencode([(key, "") for key, _value in parse_qsl(parts.query, keep_blank_values=True)]),
                        "",
                    )
                )
        except ValueError:
            safe_target = "[invalid-url]"
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "method": method,
            "target": safe_target,
            "host": decision.host,
            "state": decision.state,
            # Scope authorization is independent of the remote HTTP response.
            # A scoped 401/404/500 is still a real, allowed request attempt.
            "allowed": decision.allowed,
            "status": status,
            "reason": detail or decision.reason,
        }
        self.log.write(entry)

    def _deny(self, decision: ScopeDecision, *, method: str, target: str, status: int = 403) -> None:
        body = json.dumps(
            {
                "error": "Blocked by open-kritt scope policy.",
                "host": decision.host,
                "state": decision.state,
                "reason": decision.reason,
            }
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self._record(decision, method=method, target=target, status=status)

    def _request_allowed(self) -> bool:
        if self.request_guard is None:
            return True
        try:
            return bool(self.request_guard())
        except Exception:
            # A failed case-state check must stop traffic, not leave an active
            # tunnel running after the control plane becomes unavailable.
            return False

    def _check(self, method: str, target: str, host: str, port: int, url: str = "") -> tuple[ScopeDecision, str]:
        if not self._request_allowed():
            return ScopeDecision(False, "blocked", "review case is paused or no longer available", host), ""
        if self.policy.get("broker_only") and not is_control_plane_host(host):
            try:
                source_is_loopback = ipaddress.ip_address(self.client_address[0]).is_loopback
            except (ValueError, IndexError):
                source_is_loopback = False
            if not source_is_loopback:
                return (
                    ScopeDecision(False, "blocked", "target traffic must use the authenticated request broker", host),
                    "",
                )
        addresses = _resolve(host, port) if host else []
        decision = decide(self.policy, url=url, host=host, method=method, resolved_addresses=addresses)
        if decision.allowed and not addresses:
            decision = ScopeDecision(False, decision.state, "host did not resolve", decision.host)
        if not decision.allowed:
            return decision, ""
        # Model-provider and other control-plane calls are not target traffic;
        # they must not consume a scan's target request/rate budget.
        if not is_control_plane_host(decision.host):
            limit = self.limiter.check(decision.host, request_guard=self._request_allowed)
            if limit:
                return ScopeDecision(False, decision.state, limit, decision.host), ""
        return decision, addresses[0] if addresses else ""

    def do_CONNECT(self) -> None:  # noqa: N802
        host, _, port_text = self.path.rpartition(":")
        try:
            port = int(port_text)
        except ValueError:
            self._deny(
                ScopeDecision(False, "blocked", "invalid CONNECT target", self.path),
                method="CONNECT",
                target=self.path,
                status=400,
            )
            return
        target = f"{host}:{port}"
        decision, address = self._check("CONNECT", target, host, port)
        if not decision.allowed:
            self._deny(
                decision,
                method="CONNECT",
                target=target,
                status=429 if decision.reason == "scan request budget reached" else 403,
            )
            return
        try:
            upstream = socket.create_connection((address or host, port), timeout=30)
        except OSError as exc:
            self._deny(
                ScopeDecision(False, decision.state, f"upstream connect failed: {exc}", decision.host),
                method="CONNECT",
                target=target,
                status=502,
            )
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        self._record(decision, method="CONNECT", target=target, status=200)
        self._tunnel(upstream, target=target, host=decision.host)

    def _tunnel(self, upstream: socket.socket, *, target: str, host: str) -> None:
        client = self.connection
        idle_deadline = time.monotonic() + 60
        try:
            while True:
                if not self._request_allowed():
                    decision = ScopeDecision(False, "blocked", "review case is paused or no longer available", host)
                    self._record(decision, method="CONNECT", target=target, status=403)
                    break
                remaining = idle_deadline - time.monotonic()
                if remaining <= 0:
                    break
                poll_interval = min(0.5, remaining) if self.request_guard is not None else remaining
                readable, _, _ = select.select([client, upstream], [], [], poll_interval)
                if not readable:
                    if self.request_guard is None:
                        break
                    continue
                if client in readable:
                    data = client.recv(65536)
                    if not data:
                        break
                    upstream.sendall(data)
                    idle_deadline = time.monotonic() + 60
                if upstream in readable:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    client.sendall(data)
                    idle_deadline = time.monotonic() + 60
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _proxy_request(self, method: str) -> None:
        raw_path = self.path
        parsed = urlsplit(raw_path)
        if not parsed.scheme:
            # Origin-form request: build the URL from Host so policy still applies.
            host_header = self.headers.get("Host", "")
            parsed = urlsplit(f"http://{host_header}{raw_path}")
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        target = parsed.geturl()
        if parsed.scheme == "https":
            self._deny(
                ScopeDecision(False, "blocked", "HTTPS must use CONNECT", host),
                method=method,
                target=target,
                status=400,
            )
            return
        decision, _address = self._check(method, target, host, port, url=target)
        if not decision.allowed:
            self._deny(
                decision,
                method=method,
                target=target,
                status=429 if decision.reason == "scan request budget reached" else 403,
            )
            return

        body = b""
        length = self.headers.get("content-length")
        if length:
            try:
                body = self.rfile.read(int(length))
            except (ValueError, OSError):
                body = b""
        headers = {key: value for key, value in self.headers.items() if key.lower() not in HOP_BY_HOP}
        headers[TESTING_HEADER] = TESTING_HEADER_VALUE
        connection = http.client.HTTPConnection(host, port, timeout=30)
        try:
            path = parsed.path or "/"
            if parsed.query:
                path += f"?{parsed.query}"
            connection.request(method, path, body=body or None, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            self.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() not in HOP_BY_HOP and key.lower() != "content-length":
                    self.send_header(key, value)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            self._record(decision, method=method, target=target, status=response.status)
        except (OSError, http.client.HTTPException) as exc:
            self._deny(
                ScopeDecision(False, decision.state, f"upstream request failed: {exc}", decision.host),
                method=method,
                target=target,
                status=502,
            )
        finally:
            connection.close()

    def do_GET(self) -> None:  # noqa: N802
        self._proxy_request("GET")

    def do_HEAD(self) -> None:  # noqa: N802
        self._proxy_request("HEAD")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._proxy_request("OPTIONS")

    def do_POST(self) -> None:  # noqa: N802
        self._proxy_request("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._proxy_request("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._proxy_request("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._proxy_request("DELETE")


class _ThreadingServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        error = sys.exc_info()[1]
        if isinstance(error, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            return
        super().handle_error(request, client_address)


class ScopeProxyServer:
    """Threaded proxy bound to ``bind_host``; usable as a context manager."""

    def __init__(
        self,
        policy: dict[str, Any],
        *,
        log_path: str | Path | None = None,
        bind_host: str = "0.0.0.0",
        port: int = 0,
        request_guard: Callable[[], bool] | None = None,
        request_ledger_path: str | Path | None = None,
    ) -> None:
        self.policy = policy if isinstance(policy, dict) else {}
        self.log = ScopeLog(log_path)
        max_requests = self.policy.get("max_total_requests")
        if not isinstance(max_requests, int) or isinstance(max_requests, bool) or max_requests < 1:
            max_requests = None
        self.limiter = ScopeLimiter(
            max_requests=max_requests,
            rate_limit_rps=float(self.policy.get("rate_limit_rps") or 5),
            ledger_path=request_ledger_path or self.policy.get("request_ledger_path"),
        )
        if self.limiter.ledger is not None:
            self.policy["request_ledger_path"] = "/scope/budget/request-budget.sqlite"
        handler = type(
            "ConfiguredScopeProxyHandler",
            (ScopeProxyHandler,),
            {
                "policy": self.policy,
                "limiter": self.limiter,
                "log": self.log,
                "request_guard": request_guard,
            },
        )
        self.server = _ThreadingServer((bind_host, port), handler)
        self.thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    def start(self) -> ScopeProxyServer:
        self.thread = threading.Thread(target=self.server.serve_forever, name="scope-proxy", daemon=True)
        self.thread.start()
        return self

    def serve_forever(self) -> None:
        self.server.serve_forever()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)

    def allow_auth_origin(self, host: str) -> bool:
        """Permit a discovered identity-provider origin for login traffic only."""

        value = normalize_host(host)
        if not value or is_control_plane_host(value):
            return False
        if scope_state(self.policy, value) in {"attackable", "auth_only"}:
            return True
        # Respect an operator's explicit blocked or read-only rule. Only an
        # otherwise-unlisted redirect host can be added for the login phase.
        for item in scope_hosts(self.policy):
            candidate = normalize_host(item.get("value"))
            matches = candidate == value or candidate.startswith("*.") and value.endswith(candidate[1:])
            if matches:
                return False
        hosts = self.policy.setdefault("hosts", [])
        hosts.append({"value": value, "state": "auth_only", "source": "discovered"})
        # This is a runtime grant for the browser preflight only. Do not write
        # it to SCOPE.json, which scan agents load for their testing phase.
        return True

    def __enter__(self) -> ScopeProxyServer:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="open-kritt egress scope proxy")
    parser.add_argument("--scope-policy", required=True, help="path to SCOPE.json")
    parser.add_argument("--log", default=None, help="JSONL decision log path")
    parser.add_argument("--bind", default=os.getenv("ENGINE_SCOPE_PROXY_BIND", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("ENGINE_SCOPE_PROXY_PORT", "0")))
    parser.add_argument("--port-file", default=None, help="write the bound port here")
    parser.add_argument("--auth-secret-file", default=None, help="private per-task auth broker config")
    parser.add_argument("--auth-log", default=None, help="redacted authenticated request log")
    parser.add_argument("--request-guard-file", default=None, help="shared file that pauses scoped requests")
    args = parser.parse_args(argv)

    policy = load_scope_policy(args.scope_policy)
    if not policy:
        print(f"scope policy is missing or empty: {args.scope_policy}", file=sys.stderr)
        return 2
    guard_path = Path(args.request_guard_file) if args.request_guard_file else None

    def request_guard() -> bool:
        if guard_path is None:
            return True
        try:
            return guard_path.read_text(encoding="utf-8").strip() == "running"
        except OSError:
            return False

    server = ScopeProxyServer(
        policy,
        log_path=args.log,
        bind_host=args.bind,
        port=args.port,
        request_guard=request_guard if guard_path is not None else None,
        request_ledger_path=policy.get("request_ledger_path"),
    )
    if args.port_file:
        Path(args.port_file).write_text(str(server.port), encoding="utf-8")
    print(f"scope proxy listening on {args.bind}:{server.port}", flush=True)
    broker = None
    try:
        server.start()
        if args.auth_secret_file:
            broker = AuthBrokerServer(
                policy=policy,
                secret_file=args.auth_secret_file,
                proxy_port=server.port,
                log_path=args.auth_log,
                bind_host=args.bind,
            ).start()
            print(f"authenticated request broker listening on {args.bind}:{broker.port}", flush=True)
        if server.thread is not None:
            server.thread.join()
    except KeyboardInterrupt:
        return 0
    except Exception:
        print("could not start scoped scan services", file=sys.stderr)
        return 2
    finally:
        if broker is not None:
            broker.stop()
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
