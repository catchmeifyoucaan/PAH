"""Minimal self-hosted out-of-band callback service.

SSRF and blind-injection claims can only be proven by watching the target call
back. This runs an HTTP listener inside the engine, hands out unique token URLs
and records hits. It deliberately does not implement the Interactsh protocol; a
public base URL can be configured so a Dockerised target can reach it.

``KRITT_OAST_BASE_URL`` should be the URL a *target* can reach (for example
``http://host.docker.internal:7373``). Without it, the listener advertises its
loopback address, which only works for targets running on the engine host.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

DEFAULT_OAST_PORT = 7373
TOKEN_TTL_SECONDS = 300


@dataclass
class OastHit:
    token: str
    method: str
    path: str
    headers: dict[str, str]
    body: str
    at: float = field(default_factory=time.time)


class _OastHandler(BaseHTTPRequestHandler):
    server_version = "open-kritt-oast"

    def _record(self) -> None:
        token = urlsplit(self.path).path.strip("/").split("/")[-1]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 64_000)).decode("utf-8", "replace") if length else ""
        self.server.record(  # type: ignore[attr-defined]
            OastHit(token=token, method=self.command, path=self.path, headers=dict(self.headers), body=body)
        )
        payload = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _record
    do_POST = _record
    do_PUT = _record
    do_HEAD = _record

    def log_message(self, _format: str, *_args: Any) -> None:
        return


class OastServer:
    """Threaded callback listener with per-token hit lookup."""

    def __init__(self, *, host: str = "0.0.0.0", port: int = DEFAULT_OAST_PORT, base_url: str | None = None) -> None:
        self.server = ThreadingHTTPServer((host, port), _OastHandler)
        self.server.daemon_threads = True
        self.server.record = self._record  # type: ignore[attr-defined]
        self._hits: dict[str, list[OastHit]] = {}
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        configured = (base_url or os.getenv("KRITT_OAST_BASE_URL") or "").rstrip("/")
        self.base_url = configured or f"http://127.0.0.1:{self.port}"

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    def _record(self, hit: OastHit) -> None:
        with self._lock:
            self._hits.setdefault(hit.token, []).append(hit)

    def register(self) -> str:
        token = os.urandom(12).hex()
        with self._lock:
            self._hits[token] = []
        return token

    def url(self, token: str) -> str:
        return f"{self.base_url}/oast/{token}"

    def hits(self, token: str) -> list[OastHit]:
        with self._lock:
            return list(self._hits.get(token) or [])

    def wait(self, token: str, timeout: float = 5.0, interval: float = 0.1) -> OastHit | None:
        deadline = time.monotonic() + max(0.0, timeout)
        while time.monotonic() < deadline:
            hits = self.hits(token)
            if hits:
                return hits[0]
            time.sleep(interval)
        return None

    def start(self) -> OastServer:
        self._thread = threading.Thread(target=self.server.serve_forever, name="oast-listener", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._thread = None

    def __enter__(self) -> OastServer:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def start_oast(port: int | None = None) -> OastServer | None:
    """Start a listener on the configured port, or return None when disabled."""

    if str(os.getenv("KRITT_OAST_DISABLED") or "").lower() in ("1", "true", "yes", "on"):
        return None
    try:
        return OastServer(port=int(port or os.getenv("KRITT_OAST_PORT") or DEFAULT_OAST_PORT)).start()
    except OSError:
        return None
