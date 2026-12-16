"""Deterministic reconnaissance for live web targets.

Recon is engine-driven and cheap: it never asks a model to decide what to scan.
Every command is a fixed argv list (no shell), only scope-allowed hosts are
probed, and the parsed output is normalized into target/endpoint rows that the
worker writes to ``scan_targets`` and ``http_endpoints``.

Available tools are optional: a missing binary is skipped, never faked. The
engine image installs the pinned discovery tools (engine/Dockerfile); the
disposable web runner has its own copy for isolated scan jobs.
"""

from __future__ import annotations

import codecs
import hashlib
import http.client
import json
import os
import re
import secrets
import sqlite3
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urldefrag, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import ijson

from .model_failover import CyberSafetyBlocked
from .request_budget import RequestBudgetLedger
from .web_browser import AUTH_URL_RE, discover_in_browser
from .web_discovery import fingerprint_page, merge_profiles
from .web_scope import (
    decide,
    host_from_url,
    load_scope_policy,
    normalize_host,
    policy_from_scan,
    redact_url_query,
    scope_hosts,
    scope_state,
)
from .web_validators import redact_sensitive_text

RECON_TIMEOUT_SECONDS = 1_800
RECON_DISCOVERY_VERSION = 11
SUBDOMAIN_WORDLIST_MAX_BYTES = 1 * 1024 * 1024
SUBDOMAIN_WORDLIST_MAX_LABELS = 25_000
SUBDOMAIN_CANDIDATE_DEFAULT_LIMIT = 96
SUBDOMAIN_CANDIDATE_MAX_LIMIT = 2_000
DNS_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
CRAWL_TIMEOUT_SECONDS = 12
CRAWL_READ_CHUNK_BYTES = 64 * 1024
CRAWL_FINGERPRINT_SAMPLE_BYTES = 1_000_000
API_ROUTE_RE = re.compile(
    r"[\"'`](/(?:api|graphql|rest|v[0-9]+)(?:/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?(?:\?[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*)?)[\"'`]"
)


class ReconCancelled(RuntimeError):
    """Raised when the parent Web2 scan is paused or stopped."""


def _recon_cancelled(cancel_check: Callable[[], bool] | None) -> bool:
    return bool(cancel_check and cancel_check())


def _terminate_recon_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
    except (OSError, ProcessLookupError):
        pass
    try:
        process.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except (OSError, ProcessLookupError):
            pass
        process.communicate()


def _run_cancellable_recon_command(
    argv: list[str],
    *,
    cwd: str,
    env: dict[str, str] | None,
    timeout: int,
    cancel_check: Callable[[], bool],
) -> subprocess.CompletedProcess[str]:
    if _recon_cancelled(cancel_check):
        raise ReconCancelled("Web recon was cancelled because its scan stopped.")
    process = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=os.name == "posix",
    )
    started = time.monotonic()
    input_value = None
    while True:
        if _recon_cancelled(cancel_check):
            _terminate_recon_process(process)
            raise ReconCancelled("Web recon was cancelled because its scan stopped.")
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            _terminate_recon_process(process)
            raise subprocess.TimeoutExpired(argv, timeout)
        try:
            stdout, stderr = process.communicate(input=input_value, timeout=min(0.25, remaining))
            return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
        except subprocess.TimeoutExpired:
            input_value = None


JS_REQUEST_RE = re.compile(
    r"""\b(?P<callee>fetch|axios\.(?P<axios_method>get|post|put|patch|delete|head|options))\s*\(\s*[\"'\x60](?P<url>[^\"'\x60]+)[\"'\x60]""",
    re.IGNORECASE,
)
JS_XHR_OPEN_RE = re.compile(
    r"""\bopen\s*\(\s*[\"'](?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']\s*,\s*[\"'\x60](?P<url>[^\"'\x60]+)[\"'\x60]""",
    re.IGNORECASE,
)
JS_BODY_OBJECT_RE = re.compile(
    r"""\b(?:body|data)\s*:\s*(?:JSON\.stringify\s*\(\s*)?\{(?P<body>[^{}]{0,4000})\}""",
    re.IGNORECASE,
)
JS_INLINE_OBJECT_RE = re.compile(r""",\s*\{(?P<body>[^{}]{0,4000})\}""")
JS_OBJECT_KEY_RE = re.compile(r"""(?:^|[,\{\s])(?:[\"'](?P<quoted>[^\"']+)[\"']|(?P<plain>[A-Za-z_$][\w$-]*))\s*:""")
JS_ASSET_REFERENCE_RE = re.compile(
    r"""(?:\bimport\s*\(|\bimportScripts\s*\(|\bserviceWorker\.register\s*\(|\bnew\s+(?:Shared)?Worker\s*\(\s*(?:new\s+URL\s*\(\s*)?|\bfrom\s+)[\"'\x60](?P<url>[^\"'\x60]+)[\"'\x60]""",
    re.IGNORECASE,
)
JS_WEBSOCKET_RE = re.compile(r"""\bnew\s+WebSocket\s*\(\s*[\"'\x60](?P<url>[^\"'\x60]+)[\"'\x60]""", re.IGNORECASE)
JS_EXTERNAL_ORIGIN_RE = re.compile(r"""(?:https?|wss?)://[^\s\"'\x60<>\\)]+""", re.IGNORECASE)
JS_SOURCE_PATTERNS = {
    "location.search": re.compile(r"\blocation\.search\b", re.IGNORECASE),
    "location.hash": re.compile(r"\blocation\.hash\b", re.IGNORECASE),
    "document.URL": re.compile(r"\bdocument\.URL\b", re.IGNORECASE),
    "document.referrer": re.compile(r"\bdocument\.referrer\b", re.IGNORECASE),
    "window.name": re.compile(r"\bwindow\.name\b", re.IGNORECASE),
    "message event": re.compile(r"\baddEventListener\s*\(\s*[\"']message[\"']", re.IGNORECASE),
}
JS_SINK_PATTERNS = {
    "innerHTML": re.compile(r"\.innerHTML\s*=|\.innerHTML\s*\+=", re.IGNORECASE),
    "outerHTML": re.compile(r"\.outerHTML\s*=", re.IGNORECASE),
    "insertAdjacentHTML": re.compile(r"\.insertAdjacentHTML\s*\(", re.IGNORECASE),
    "document.write": re.compile(r"\bdocument\.write(?:ln)?\s*\(", re.IGNORECASE),
    "eval": re.compile(r"\beval\s*\(", re.IGNORECASE),
    "Function constructor": re.compile(r"\bnew\s+Function\s*\(", re.IGNORECASE),
}
JAVASCRIPT_ANALYSIS_VERSION = 2
SPA_TECH_RE = re.compile(r"(?:react|next(?:\.js)?|vue|nuxt|angular|svelte|webpack|vite)", re.I)
SHARED_INFRA_TECH = {
    "amazon cloudfront",
    "cloudflare",
    "cloudflare bot management",
    "hsts",
    "http/3",
    "nginx",
}


def product_hypotheses(targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Infer possible shared products from matching per-host app fingerprints."""

    groups: dict[str, dict[str, Any]] = {}
    for target in targets:
        technologies = target.get("tech") if isinstance(target.get("tech"), list) else []
        names = set()
        for item in technologies:
            name = str(item if isinstance(item, str) else item.get("name") if isinstance(item, dict) else "").strip()
            if name and name.lower() not in SHARED_INFRA_TECH:
                names.add(name)
        names = sorted(names, key=str.lower)
        if not names:
            continue
        signature = "|".join(name.lower() for name in names)
        group = groups.setdefault(signature, {"technologies": names, "hosts": []})
        host = normalize_host(target.get("value"))
        if host and host not in group["hosts"]:
            group["hosts"].append(host)
    return [
        {
            "id": "|".join(name.lower() for name in group["technologies"]),
            "technologies": group["technologies"],
            "hosts": sorted(group["hosts"]),
            "state": "inferred",
            "confidence": 0.72 if len(group["technologies"]) > 1 else 0.52,
            "basis": "matching per-host technology fingerprints; product relationship is not confirmed",
        }
        for group in groups.values()
        if len(group["hosts"]) > 1
    ]


@dataclass(frozen=True)
class ReconStep:
    name: str
    argv: tuple[str, ...]
    output: str


@dataclass
class ReconResult:
    executed: list[str] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    targets: list[dict[str, Any]] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    target_profile: dict[str, Any] = field(default_factory=dict)
    # Runtime-only session material. Never serialize it into scan metadata.
    auth_headers: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)

    def as_dict(self) -> dict[str, Any]:
        return {
            "executed": self.executed,
            "skipped": self.skipped,
            "targets": self.targets,
            "endpoints": self.endpoints,
            "errors": self.errors,
            "target_profile": self.target_profile,
        }


def _tool(name: str, env: dict[str, str] | None = None) -> str | None:
    return shutil.which(name, path=(env or {}).get("PATH"))


def _safe_diagnostic(value: Any, *, limit: int = 500) -> str:
    """Keep useful recon failures while removing common credential patterns."""

    return redact_sensitive_text(str(value or ""), max_chars=limit)


def scope_targets(scan: dict[str, Any], policy: dict[str, Any]) -> list[str]:
    """Hosts recon may probe: attackable scope entries only."""

    spec = scan.get("target_spec")
    if isinstance(spec, str):
        try:
            spec = json.loads(spec)
        except json.JSONDecodeError:
            spec = {}
    spec = spec if isinstance(spec, dict) else {}
    hosts: list[str] = []
    for host in list(spec.get("entries") or []) + [host_from_url(url) for url in spec.get("start_urls") or []]:
        value = normalize_host(host)
        # Wildcard entries authorize matching hostnames, not a literal HTTP
        # hostname. They are expanded from passive enumeration below.
        if value.startswith("*."):
            continue
        if not value or value in hosts:
            continue
        if scope_state(policy, value) != "attackable":
            continue
        if not decide(policy, host=value, method="GET").allowed:
            continue
        hosts.append(value)
    return hosts


def wildcard_scope_roots(policy: dict[str, Any]) -> list[str]:
    """Return base domains whose wildcard children are explicitly attackable."""

    roots: list[str] = []
    for item in scope_hosts(policy):
        value = normalize_host(item.get("value"))
        if not value.startswith("*.") or scope_state(policy, value) != "attackable":
            continue
        root = value[2:]
        if root and root not in roots:
            roots.append(root)
    return roots


def recon_plan(
    *,
    kind: str,
    hosts: Sequence[str],
    start_urls: Sequence[str],
    policy: dict[str, Any],
    wildcard_roots: Sequence[str] = (),
    env: dict[str, str] | None = None,
    port_scan: bool = False,
) -> tuple[list[ReconStep], list[dict[str, str]]]:
    """Build the fixed tool plan, skipping binaries that are not installed."""

    steps: list[ReconStep] = []
    skipped: list[dict[str, str]] = []
    roots = list(dict.fromkeys(normalize_host(root) for root in wildcard_roots if normalize_host(root)))
    if not hosts and not roots:
        return steps, [{"tool": "recon", "reason": "no attackable hosts in scope"}]

    targets_file = "recon/hosts.txt"
    roots_file = "recon/roots.txt"

    def add(name: str, argv: list[str], output: str) -> None:
        if _tool(name, env) is None:
            skipped.append({"tool": name, "reason": "not installed"})
            return
        steps.append(ReconStep(name=name, argv=tuple(argv), output=output))

    if kind in {"domain", "domain_list"} and roots:
        add(
            "subfinder",
            [
                "subfinder",
                "-dL",
                roots_file,
                "-all",
                "-silent",
                "-duc",
                "-o",
                "recon/subdomains.txt",
            ],
            "recon/subdomains.txt",
        )
    archive_targets = roots or list(dict.fromkeys(normalize_host(host) for host in hosts if normalize_host(host)))
    if archive_targets:
        gau_argv = [
            "gau",
            "--providers",
            "wayback,commoncrawl,otx,urlscan",
            "--json",
        ]
        if roots:
            gau_argv.append("--subs")
        gau_argv.extend(archive_targets)
        add("gau", gau_argv, "recon/historical_urls.jsonl")
    if hosts or roots:
        add(
            "dnsx",
            [
                "dnsx",
                "-l",
                targets_file,
                "-silent",
                "-json",
                "-rl",
                str(max(1, min(50, int(policy.get("rate_limit_rps") or 5)))),
                "-o",
                "recon/dns.jsonl",
            ],
            "recon/dns.jsonl",
        )
        add(
            "httpx",
            [
                "httpx",
                "-l",
                targets_file,
                "-silent",
                "-json",
                "-no-color",
                "-title",
                "-tech-detect",
                "-tls-probe",
                "-status-code",
                "-o",
                "recon/http.jsonl",
            ],
            "recon/http.jsonl",
        )
    if port_scan and (hosts or roots):
        add(
            "naabu",
            ["naabu", "-l", targets_file, "-silent", "-top-ports", "100", "-o", "recon/ports.txt"],
            "recon/ports.txt",
        )
    if start_urls or hosts or roots:
        add(
            "katana",
            [
                "katana",
                "-list",
                "recon/urls.txt",
                "-silent",
                "-jsonl",
                "-jc",
                "-d",
                "1",
                "-rl",
                "2",
                "-c",
                "2",
                # Keep route and response metadata, but do not retain raw
                # requests or full response bodies in the workspace JSONL.
                "-omit-raw",
                "-omit-body",
                "-o",
                "recon/crawl.jsonl",
            ],
            "recon/crawl.jsonl",
        )
    return steps, skipped


def parse_httpx_jsonl(lines: Iterable[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        if not url:
            continue
        tls = item.get("tls") if isinstance(item.get("tls"), dict) else {}
        certificate = tls.get("certificate") if isinstance(tls.get("certificate"), dict) else tls
        fingerprint_hash = certificate.get("fingerprint_hash") if isinstance(certificate, dict) else None
        if not isinstance(fingerprint_hash, dict):
            fingerprint_hash = tls.get("fingerprint_hash") if isinstance(tls.get("fingerprint_hash"), dict) else {}
        tls_fingerprint = str(fingerprint_hash.get("sha256") or "").strip().lower()
        if not re.fullmatch(r"[a-f0-9]{64}", tls_fingerprint):
            tls_fingerprint = ""
        raw_names: list[Any] = []
        if isinstance(certificate, dict):
            for key in ("dns_names", "subject_an", "subject_alt_names", "san", "names"):
                value = certificate.get(key)
                if isinstance(value, list):
                    raw_names.extend(value[:100])
                elif value:
                    raw_names.extend(str(value).split(","))
        certificate_names = []
        for raw_name in raw_names:
            value = str(raw_name or "").strip()
            if value.lower().startswith("dns:"):
                value = value[4:].strip()
            value = value.lower().rstrip(".")
            host = value[2:] if value.startswith("*.") else value
            labels = host.split(".") if host else []
            if (
                labels
                and len(host) <= 253
                and all(DNS_LABEL_RE.fullmatch(label) for label in labels)
                and value not in certificate_names
            ):
                certificate_names.append(value[:253])
        rows.append(
            {
                "url": url,
                "host": host_from_url(url),
                "status": item.get("status_code") or item.get("status"),
                "title": item.get("title"),
                "tech": item.get("tech") or [],
                "content_type": item.get("content_type"),
                "tls_fingerprint": tls_fingerprint,
                "certificate_names": certificate_names[:100],
            }
        )
    return rows


def parse_katana_jsonl(lines: Iterable[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        request = item.get("request") if isinstance(item.get("request"), dict) else {}
        url = str(
            item.get("url") or request.get("url") or request.get("endpoint") or item.get("endpoint") or ""
        ).strip()
        if not url:
            continue
        method = str(item.get("method") or request.get("method") or "GET").upper()
        response = item.get("response") if isinstance(item.get("response"), dict) else {}
        status = item.get("status_code")
        if status is None:
            status = item.get("status")
        if status is None:
            status = response.get("status_code", response.get("status"))
        rows.append({"url": url, "method": method, "status": status, "source": "crawl"})
    return rows


def parse_gau_jsonl(lines: Iterable[str]) -> list[dict[str, Any]]:
    """Parse passive archive URLs without retaining query values or fragments."""

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            item = line
        raw_url = item.get("url") if isinstance(item, dict) else item
        url = str(raw_url or "").strip()
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
            continue
        safe_url = redact_url_query(url)
        if safe_url in seen:
            continue
        seen.add(safe_url)
        rows.append({"url": safe_url, "method": "GET", "source": "historical_archive"})
    return rows


def parse_subfinder_lines(lines: Iterable[str]) -> list[str]:
    hosts = []
    for line in lines:
        value = normalize_host(line)
        if value and "*" not in value and "/" not in value and value not in hosts:
            hosts.append(value)
    return hosts


def _subdomain_candidate_limit(env: dict[str, str] | None) -> int:
    values = env or {}
    raw = values.get("ENGINE_WEB_MAX_SUBDOMAIN_CANDIDATES") or os.getenv("ENGINE_WEB_MAX_SUBDOMAIN_CANDIDATES")
    try:
        configured = int(raw) if raw else SUBDOMAIN_CANDIDATE_DEFAULT_LIMIT
    except (TypeError, ValueError):
        configured = SUBDOMAIN_CANDIDATE_DEFAULT_LIMIT
    return max(1, min(SUBDOMAIN_CANDIDATE_MAX_LIMIT, configured))


def _load_subdomain_wordlist(
    data_dir: str | Path | None,
    env: dict[str, str] | None,
) -> tuple[list[str], dict[str, Any]]:
    """Load a bounded local DNS-label list; never fetch a wordlist at scan time."""

    values = env or {}
    configured = str(
        values.get("ENGINE_WEB_SUBDOMAIN_WORDLIST") or os.getenv("ENGINE_WEB_SUBDOMAIN_WORDLIST") or ""
    ).strip()
    data_root = Path(data_dir or values.get("ENGINE_DATA_DIR") or os.getenv("ENGINE_DATA_DIR", "/data"))
    if configured:
        path = Path(configured).expanduser()
        if not path.is_absolute():
            path = data_root / path
        source = "operator_configured"
    else:
        path = data_root / "web-subdomain-labels.txt"
        source = "data_directory_default"

    metadata: dict[str, Any] = {
        "state": "not_configured",
        "source": source,
        "valid_labels": 0,
        "invalid_lines": 0,
        "truncated": False,
        "max_file_bytes": SUBDOMAIN_WORDLIST_MAX_BYTES,
        "max_labels": SUBDOMAIN_WORDLIST_MAX_LABELS,
    }
    try:
        if not path.is_file():
            metadata["state"] = "not_found"
            return [], metadata
        with path.open("rb") as handle:
            content = handle.read(SUBDOMAIN_WORDLIST_MAX_BYTES + 1)
    except OSError:
        metadata["state"] = "unavailable"
        return [], metadata
    if len(content) > SUBDOMAIN_WORDLIST_MAX_BYTES:
        metadata["state"] = "too_large"
        return [], metadata

    labels: list[str] = []
    seen: set[str] = set()
    lines = content.decode("utf-8", errors="replace").splitlines()
    for line in lines:
        candidate = line.split("#", 1)[0].strip().lower().rstrip(".")
        if not candidate:
            continue
        if not DNS_LABEL_RE.fullmatch(candidate):
            metadata["invalid_lines"] += 1
            continue
        if candidate in seen:
            continue
        if len(labels) >= SUBDOMAIN_WORDLIST_MAX_LABELS:
            metadata["truncated"] = True
            break
        seen.add(candidate)
        labels.append(candidate)
    metadata["state"] = "loaded" if labels else "empty"
    metadata["valid_labels"] = len(labels)
    return labels, metadata


def generate_subdomain_candidates(
    wildcard_roots: Sequence[str],
    known_hosts: Sequence[str],
    *,
    limit: int = SUBDOMAIN_CANDIDATE_DEFAULT_LIMIT,
    extra_labels: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Generate a bounded and fairly distributed candidate set beneath allowed roots.

    The explicit root from scope is authoritative; this avoids guessing a
    registrable domain with a brittle dot-counting rule. Observed labels and an
    optional local wordlist seed first-, second-, and third-level candidates.
    """

    common = (
        "api", "app", "auth", "admin", "account", "accounts", "cdn", "console", "dev", "docs",
        "files", "graphql", "internal", "login", "mobile", "portal", "preview", "qa", "stage",
        "staging", "static", "test", "upload", "www",
    )
    candidate_limit = max(1, min(SUBDOMAIN_CANDIDATE_MAX_LIMIT, int(limit)))
    known = {host for raw_host in known_hosts if (host := normalize_host(raw_host))}
    rows: list[dict[str, Any]] = []
    seen: set[str] = set(known)
    roots: list[str] = []
    for raw_root in wildcard_roots:
        root = normalize_host(raw_root).removeprefix("*.")
        if (
            root
            and len(root) <= 253
            and all(DNS_LABEL_RE.fullmatch(label) for label in root.split("."))
            and root not in roots
        ):
            roots.append(root)
    if not roots:
        return []

    base_quota, extra_quota = divmod(candidate_limit, len(roots))
    for root_index, root in enumerate(roots):
        root_limit = base_quota + (1 if root_index < extra_quota else 0)
        if root_limit <= 0:
            continue
        root_rows: list[dict[str, Any]] = []
        observed_prefixes: list[tuple[str, ...]] = []
        observed_labels: list[str] = []
        suffix = f".{root}"
        for raw_host in known_hosts:
            host = normalize_host(raw_host)
            if not host.endswith(suffix):
                continue
            prefix = host[: -len(suffix)]
            labels = tuple(label for label in prefix.split(".") if label)
            if not 1 <= len(labels) <= 3:
                continue
            if labels not in observed_prefixes:
                observed_prefixes.append(labels)
            for label in labels:
                if label not in observed_labels and DNS_LABEL_RE.fullmatch(label):
                    observed_labels.append(label)

        wordlist_labels = []
        for raw_label in extra_labels:
            label = str(raw_label).strip().lower().rstrip(".")
            if DNS_LABEL_RE.fullmatch(label) and label not in wordlist_labels:
                wordlist_labels.append(label)
        labels = list(dict.fromkeys([*observed_labels, *wordlist_labels, *common]))

        def add(candidate_labels: Sequence[str], source: str) -> None:
            if len(root_rows) >= root_limit:
                return
            clean = [str(label).lower() for label in candidate_labels]
            if not clean or any(not DNS_LABEL_RE.fullmatch(label) for label in clean):
                return
            host = ".".join([*clean, root])
            if (
                len(host) > 253
                or host in seen
                or not decide({"hosts": [{"value": f"*.{root}", "state": "attackable"}]}, host=host).allowed
            ):
                return
            seen.add(host)
            root_rows.append({"host": host, "root": root, "depth": len(clean), "source": source})

        first_level_limit = min(root_limit, max(1, root_limit // 3))
        for label in labels:
            source = (
                "observed_label"
                if label in observed_labels
                else "operator_wordlist"
                if label in wordlist_labels
                else "service_label"
            )
            add([label], source)
            if len(root_rows) >= first_level_limit:
                break

        first_level_count = len(root_rows)
        pair_limit = min(root_limit - first_level_count, max(0, root_limit // 2))
        pair_count = 0
        observed_for_pairs = observed_labels[:24]
        pair_labels = [label for label in labels if label not in observed_for_pairs]
        if observed_for_pairs:
            for observed in observed_for_pairs:
                for service in pair_labels:
                    pair_source = "operator_wordlist_pair" if service in wordlist_labels else "observed_service_pair"
                    add([service, observed], pair_source)
                    add([observed, service], pair_source)
                    pair_count = len(root_rows) - first_level_count
                    if pair_count >= pair_limit or len(root_rows) >= root_limit:
                        break
                if pair_count >= pair_limit or len(root_rows) >= root_limit:
                    break
        else:
            for first in labels[:128]:
                for second in labels[:128]:
                    if first == second:
                        continue
                    pair_source = (
                        "operator_wordlist_pair"
                        if first in wordlist_labels or second in wordlist_labels
                        else "service_pair"
                    )
                    add([first, second], pair_source)
                    pair_count = len(root_rows) - first_level_count
                    if pair_count >= pair_limit or len(root_rows) >= root_limit:
                        break
                if pair_count >= pair_limit or len(root_rows) >= root_limit:
                    break

        prefixes_for_third_level = observed_prefixes[:32]
        if not prefixes_for_third_level:
            # Without observed labels, still include a small, bounded sample
            # of three-label names beneath an explicitly authorized wildcard.
            for first in labels[:64]:
                for second in labels[:64]:
                    if first == second:
                        continue
                    for third in labels[:64]:
                        if third in {first, second}:
                            continue
                        source = (
                            "operator_wordlist_third_level"
                            if any(label in wordlist_labels for label in (first, second, third))
                            else "service_third_level"
                        )
                        add([first, second, third], source)
                        if len(root_rows) >= root_limit:
                            break
                    if len(root_rows) >= root_limit:
                        break
                if len(root_rows) >= root_limit:
                    break
        for prefix in prefixes_for_third_level:
            if len(prefix) == 2:
                for service in labels:
                    source = "operator_wordlist_third_level" if service in wordlist_labels else "observed_third_level"
                    add([service, *prefix], source)
                    if len(root_rows) >= root_limit:
                        break
            elif len(prefix) == 1:
                for first in labels[:128]:
                    for second in labels[:128]:
                        if first == second:
                            continue
                        source = (
                            "operator_wordlist_third_level"
                            if first in wordlist_labels or second in wordlist_labels
                            else "observed_third_level"
                        )
                        add([first, second, *prefix], source)
                        if len(root_rows) >= root_limit:
                            break
                    if len(root_rows) >= root_limit:
                        break
            if len(root_rows) >= root_limit:
                break

        if len(root_rows) < root_limit:
            for label in labels[first_level_limit:]:
                source = "operator_wordlist" if label in wordlist_labels else "service_label"
                add([label], source)
                if len(root_rows) >= root_limit:
                    break
        rows.extend(root_rows)
    return rows[:candidate_limit]


def parse_dnsx_jsonl(lines: Iterable[str]) -> dict[str, dict[str, list[str]]]:
    """Extract bounded A/AAAA/CNAME evidence from dnsx JSON output."""

    results: dict[str, dict[str, list[str]]] = {}
    for line in lines:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        host = normalize_host(item.get("host") or item.get("input") or item.get("name") or item.get("domain"))
        if not host:
            continue
        row: dict[str, list[str]] = {}
        for key in ("a", "aaaa", "cname"):
            raw = item.get(key)
            values = raw if isinstance(raw, list) else [raw] if raw else []
            row[key] = list(dict.fromkeys(str(value).strip().lower()[:255] for value in values if str(value).strip()))[:16]
        if any(row.values()):
            results[host] = row
    return results


def _dns_fingerprint(row: dict[str, list[str]] | None) -> tuple[str, ...]:
    if not isinstance(row, dict):
        return ()
    return tuple(f"{key}:{value}" for key in ("a", "aaaa", "cname") for value in sorted(row.get(key) or []))


def _http_fingerprint(row: dict[str, Any], host: str) -> tuple[Any, ...] | None:
    status = row.get("status")
    scheme = str(urlsplit(str(row.get("url") or "")).scheme or "").lower()
    title = re.sub(re.escape(host), "[host]", str(row.get("title") or "").strip().lower())
    tech = tuple(sorted(str(value).strip().lower() for value in row.get("tech") or [] if str(value).strip()))
    content_type = str(row.get("content_type") or "").split(";", 1)[0].strip().lower()
    tls_fingerprint = str(row.get("tls_fingerprint") or "").strip().lower()
    if not status and not title and not tech and not content_type and not tls_fingerprint:
        return None
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    return scheme, status, title, tech, content_type, tls_fingerprint


def endpoints_from_urls(urls: Iterable[dict[str, Any]], *, source: str = "recon") -> list[dict[str, Any]]:
    endpoints: list[dict[str, Any]] = []
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for item in urls:
        url = str(item.get("url") or "")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            continue
        method = str(item.get("method") or "GET").upper()
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        safe_query = urlencode([(name, "") for name, _value in query_pairs])
        safe_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", safe_query, ""))
        key = (method, safe_url)
        params = [name for name, _value in query_pairs]
        params.extend(str(name) for name in item.get("params") or [] if str(name).strip())
        raw_body_params = item.get("body_params")
        body_params = (
            [str(name) for name in raw_body_params if str(name).strip()] if isinstance(raw_body_params, list) else []
        )
        endpoint = seen.get(key)
        if endpoint:
            endpoint["params"] = list(dict.fromkeys([*endpoint["params"], *params]))
            endpoint["body_params"] = list(dict.fromkeys([*endpoint.get("body_params", []), *body_params]))
            endpoint["auth_profiles"] = list(
                dict.fromkeys([*(endpoint.get("auth_profiles") or []), *(item.get("auth_profiles") or [])])
            )
            incoming_status = item.get("response_status", item.get("status"))
            if incoming_status is not None:
                endpoint["response_status"] = incoming_status
            if item.get("content_type"):
                endpoint["content_type"] = item["content_type"]
            if endpoint.get("source") == source and item.get("source"):
                endpoint["source"] = item["source"]
            continue
        endpoint = {
            "host": parsed.hostname.lower(),
            "method": method,
            "url": safe_url,
            "path": parsed.path or "/",
            "params": list(dict.fromkeys(params)),
            "body_params": list(dict.fromkeys(body_params)),
            "source": item.get("source") or source,
            "content_type": item.get("content_type"),
            "response_status": item.get("response_status", item.get("status")),
            "context_file": item.get("context_file"),
            "workflow_hints": list(item.get("workflow_hints") or []),
            "auth_profiles": list(dict.fromkeys(item.get("auth_profiles") or [])),
        }
        seen[key] = endpoint
        endpoints.append(endpoint)
    return endpoints


class _NoRedirectHandler(HTTPRedirectHandler):
    """Keep redirects visible so recon can scope-check before following them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _SurfaceParser(HTMLParser):
    """Extract navigation, browser assets, and form shapes without submitting them."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.manifests: list[str] = []
        self.modulepreloads: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value or "" for key, value in attrs}
        lowered = tag.lower()
        if lowered in {"a", "area"} and values.get("href"):
            self.links.append(values["href"])
        if lowered == "script" and values.get("src"):
            self.scripts.append(values["src"])
        if lowered == "link" and values.get("href"):
            rel = {item.strip().lower() for item in values.get("rel", "").split()}
            if "manifest" in rel:
                self.manifests.append(values["href"])
            if "modulepreload" in rel or "preload" in rel and values.get("as", "").lower() == "script":
                self.modulepreloads.append(values["href"])
        if lowered == "form":
            self._form = {
                "url": values.get("action") or "",
                "method": (values.get("method") or "GET").upper(),
                "params": [],
                "source": "form",
            }
        elif self._form is not None and lowered in {"input", "select", "textarea", "button"}:
            name = values.get("name")
            if name and name not in self._form["params"]:
                self._form["params"].append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _in_scope_url(url: str, policy: dict[str, Any], hosts: set[str], method: str = "GET") -> bool:
    if not isinstance(url, str) or len(url) > 8_192 or any(ord(char) <= 32 or ord(char) == 127 for char in url):
        return False
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        return False
    decision = decide(policy, url=url, method=method)
    return decision.allowed and decision.host in hosts


def _is_static_asset(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return path.endswith(
        (
            ".css",
            ".eot",
            ".gif",
            ".ico",
            ".jpeg",
            ".jpg",
            ".js",
            ".map",
            ".png",
            ".svg",
            ".ttf",
            ".webp",
            ".webmanifest",
            ".woff",
            ".woff2",
        )
    )


def _crawl_visit_key(url: str) -> str:
    """Deduplicate dynamic query values so cursor pagination cannot crawl forever."""

    parts = urlsplit(url)
    query_names = [(name, "") for name, _value in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", urlencode(query_names), ""))


def _crawl_family_key(url: str) -> str:
    """Group repeated object URLs while retaining their concrete routes in inventory."""
    parts = urlsplit(_crawl_visit_key(url))
    path = re.sub(r"/[0-9]+(?=/|$)", "/{id}", parts.path)
    path = re.sub(r"/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}(?=/|$)", "/{id}", path)
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def _add_openapi_routes(
    stream, url: str, policy: dict[str, Any], allowed_hosts: set[str], add_endpoint, diagnostics
) -> None:
    """Read an OpenAPI paths map incrementally so large specs do not truncate recon."""

    try:
        is_openapi = any(
            prefix in {"openapi", "swagger"} and event == "string" and bool(value)
            for prefix, event, value in ijson.parse(stream)
        )
        if not is_openapi:
            return
        stream.seek(0)
        for raw_path, path_item in ijson.kvitems(stream, "paths"):
            if not isinstance(raw_path, str) or not isinstance(path_item, dict):
                continue
            for raw_method, raw_operation in path_item.items():
                method = str(raw_method).upper()
                if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
                    continue
                operation = raw_operation if isinstance(raw_operation, dict) else {}
                params = []
                for parameter in [*(path_item.get("parameters") or []), *(operation.get("parameters") or [])]:
                    if isinstance(parameter, dict) and parameter.get("name"):
                        params.append(str(parameter["name"]))
                body_schema = (operation.get("requestBody") or {}).get("content") or {}
                for media in body_schema.values() if isinstance(body_schema, dict) else []:
                    schema = media.get("schema") if isinstance(media, dict) else None
                    properties = schema.get("properties") if isinstance(schema, dict) else None
                    if isinstance(properties, dict):
                        params.extend(str(name) for name in properties)
                route = urldefrag(urljoin(url, raw_path))[0]
                if _in_scope_url(route, policy, allowed_hosts):
                    add_endpoint(route, method, source="openapi", params=list(dict.fromkeys(params)))
    except Exception as exc:
        if diagnostics is not None:
            diagnostics.append(
                {
                    "kind": "openapi_parse_failed",
                    "url": redact_url_query(url),
                    "error_type": type(exc).__name__,
                }
            )


def _crawl_start_urls(
    *,
    start_urls: Sequence[str],
    hosts: Sequence[str],
    policy: dict[str, Any],
    env: dict[str, str] | None,
    profile_rows: list[dict[str, Any]] | None = None,
    crawl_diagnostics: list[dict[str, Any]] | None = None,
    javascript_assets: list[dict[str, Any]] | None = None,
    javascript_asset_callback: Callable[[dict[str, Any]], None] | None = None,
    surface_callback: Callable[[str, list[dict[str, Any]]], None] | None = None,
    follow_discovered_pages: bool = True,
    fetch_script_assets: bool = False,
    cancel_check: Callable[[], bool] | None = None,
) -> list[dict[str, Any]]:
    """Fetch seed pages through the mandatory scope proxy and collect route candidates."""

    proxy = (env or {}).get("HTTPS_PROXY") or (env or {}).get("https_proxy")
    proxy = proxy or (env or {}).get("HTTP_PROXY") or (env or {}).get("http_proxy")
    if not proxy:
        if crawl_diagnostics is not None:
            crawl_diagnostics.append({"kind": "crawler_unavailable", "reason": "scope_proxy_unavailable"})
        return []

    allowed_hosts = set(hosts)
    seeds: list[str] = []
    for raw_url in start_urls:
        url, _fragment = urldefrag(str(raw_url).strip())
        if url and _in_scope_url(url, policy, allowed_hosts):
            seeds.append(url)
    if not seeds:
        for host in hosts:
            url = f"https://{host}/"
            if _in_scope_url(url, policy, allowed_hosts):
                seeds.append(url)

    result: list[dict[str, Any]] = []
    endpoints_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    pending_surface_rows: list[dict[str, Any]] = []
    asset_parent_by_key: dict[str, set[str]] = {}
    queue = deque((url, "page") for url in seeds)
    seen_pages: set[str] = set()
    last_request_by_host: dict[str, float] = {}
    rate = policy.get("rate_limit_rps", 5)
    try:
        # The scope policy is already validated by intake. Honor that value;
        # a second hidden five-request ceiling made recon slower than the
        # operator's configured rate and was not reflected in scan progress.
        min_interval = 1 / max(0.1, float(rate))
    except (TypeError, ValueError):
        min_interval = 0.2
    opener = build_opener(
        ProxyHandler({"http": proxy, "https": proxy}),
        _NoRedirectHandler(),
    )

    def add_endpoint(
        url: str,
        method: str = "GET",
        *,
        source: str = "crawl",
        params=None,
        body_params=None,
        status: int | None = None,
        content_type: str | None = None,
    ) -> None:
        if not _in_scope_url(url, policy, allowed_hosts, str(method or "GET").upper()):
            return
        normalized, _fragment = urldefrag(url)
        parts = urlsplit(normalized)
        normalized = urlunsplit(
            (
                parts.scheme,
                parts.netloc,
                parts.path or "/",
                urlencode([(name, "") for name, _value in parse_qsl(parts.query, keep_blank_values=True)]),
                "",
            )
        )
        verb = str(method or "GET").upper()
        if _is_static_asset(normalized) or not _in_scope_url(normalized, policy, allowed_hosts, verb):
            return
        key = (verb, normalized)
        existing = endpoints_by_key.get(key)
        if existing:
            before = json.dumps(existing, sort_keys=True, ensure_ascii=False)
            existing["params"] = list(dict.fromkeys([*existing.get("params", []), *(params or [])]))
            existing["body_params"] = list(dict.fromkeys([*existing.get("body_params", []), *(body_params or [])]))
            sources = {value.strip() for value in str(existing.get("source") or "").split(",") if value.strip()}
            sources.update(value.strip() for value in str(source or "crawl").split(",") if value.strip())
            existing["source"] = ",".join(sorted(sources))
            if status is not None:
                existing["response_status"] = status
            if content_type:
                existing["content_type"] = content_type
            if before != json.dumps(existing, sort_keys=True, ensure_ascii=False):
                pending_surface_rows.append(dict(existing))
            return
        endpoint = {
            "url": normalized,
            "method": verb,
            "params": list(params or []),
            "body_params": list(body_params or []),
            "source": source,
            "response_status": status,
            "content_type": content_type,
        }
        endpoints_by_key[key] = endpoint
        result.append(endpoint)
        pending_surface_rows.append(dict(endpoint))

    def record_client_asset(asset: dict[str, Any]) -> None:
        asset.setdefault("analysis_version", JAVASCRIPT_ANALYSIS_VERSION)
        asset.setdefault("observed_at", datetime.now(timezone.utc).isoformat())
        asset_key = _crawl_visit_key(str(asset.get("url") or "")) if asset.get("url") else ""
        if asset_key and asset_parent_by_key.get(asset_key):
            asset["referenced_by"] = sorted(asset_parent_by_key[asset_key])
        if javascript_assets is not None:
            javascript_assets.append(asset)
        if javascript_asset_callback is not None:
            javascript_asset_callback(dict(asset))

    def enqueue_asset(raw_asset: str, kind: str, *, parent_url: str) -> None:
        raw_asset = str(raw_asset or "").strip()
        if not raw_asset or len(raw_asset) > 2_048 or any(ord(char) <= 32 or ord(char) == 127 for char in raw_asset):
            if crawl_diagnostics is not None:
                crawl_diagnostics.append(
                    {
                        "kind": "invalid_discovered_asset_url",
                        "parent_url": redact_url_query(parent_url),
                        "reference_kind": kind,
                        "reason": "empty, oversized, whitespace, or control character",
                    }
                )
            return
        resolved = urldefrag(urljoin(parent_url, raw_asset.strip()))[0]
        try:
            parts = urlsplit(resolved)
        except ValueError:
            return
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return
        asset_key = _crawl_visit_key(resolved)
        if not _in_scope_url(resolved, policy, allowed_hosts):
            try:
                if parts.hostname.lower().rstrip(".") not in allowed_hosts:
                    safe_origin = f"{parts.scheme.lower()}://{parts.hostname.lower().rstrip('.')}"
                    if parts.port:
                        safe_origin += f":{parts.port}"
                    record_client_asset(
                        {
                            "url": safe_origin,
                            "asset_kind": "external_dependency",
                            "state": "static_reference",
                            "reference_kind": kind,
                            "reference_host": host_from_url(parent_url),
                            "referenced_by": [redact_url_query(parent_url)],
                        }
                    )
            except ValueError:
                pass
            return
        safe_parent = redact_url_query(parent_url)
        asset_parent_by_key.setdefault(asset_key, set()).add(safe_parent)
        if asset_key not in queued:
            queue.append((resolved, kind))
            queued.add(asset_key)

    def flush_surface(stage: str) -> None:
        if surface_callback and pending_surface_rows:
            surface_callback(stage, [dict(row) for row in pending_surface_rows])
            pending_surface_rows.clear()

    for seed in seeds:
        # Preserve an operator-supplied URL as a real candidate even when the
        # server is unavailable or optional recon binaries are absent.
        add_endpoint(seed, source="target")
    flush_surface("fallback_crawl")

    queued = {_crawl_visit_key(url) for url, _asset_kind in queue}
    try:
        max_pages = max(10, min(5000, int(policy.get("max_recon_pages") or 250)))
    except (TypeError, ValueError):
        max_pages = 250
    page_fetches = 0
    asset_fetches = 0
    page_fetches_by_host: dict[str, int] = {}
    page_fetches_by_family: dict[str, int] = {}
    deferred_pages = 0
    deferred_assets = 0
    while queue:
        if _recon_cancelled(cancel_check):
            raise ReconCancelled("Web recon was cancelled because its scan stopped.")
        url, asset_kind = queue.popleft()
        is_script = asset_kind in {"script", "worker"}
        is_manifest = asset_kind == "manifest"
        page_key = _crawl_visit_key(url)
        if page_key in seen_pages or not _in_scope_url(url, policy, allowed_hosts):
            continue
        seen_pages.add(page_key)
        host = host_from_url(url)
        if asset_kind == "page":
            family = _crawl_family_key(url)
            if (
                page_fetches >= max_pages
                or page_fetches_by_host.get(host, 0) >= min(80, max_pages)
                or page_fetches_by_family.get(family, 0) >= 2
            ):
                deferred_pages += 1
                continue
            page_fetches += 1
            page_fetches_by_host[host] = page_fetches_by_host.get(host, 0) + 1
            page_fetches_by_family[family] = page_fetches_by_family.get(family, 0) + 1
        elif asset_fetches >= min(100, max_pages):
            deferred_assets += 1
            continue
        else:
            asset_fetches += 1
        delay = min_interval - (time.monotonic() - last_request_by_host.get(host, 0.0))
        if delay > 0:
            time.sleep(delay)
        last_request_by_host[host] = time.monotonic()

        request = Request(
            url,
            headers={
                "User-Agent": "open-kritt/1.0 (+authorized security assessment)",
                "Accept": "text/html,application/xhtml+xml,application/json,text/javascript,*/*;q=0.5",
                "X-Kritt-Testing": "open-kritt",
            },
            method="GET",
        )
        response = None
        status = 0
        try:
            response = opener.open(request, timeout=CRAWL_TIMEOUT_SECONDS)
            status = int(getattr(response, "status", 200))
        except HTTPError as exc:
            response = exc
            status = int(exc.code)
        except (OSError, URLError, TimeoutError, ValueError, http.client.InvalidURL) as exc:
            if crawl_diagnostics is not None:
                crawl_diagnostics.append(
                    {
                        "kind": "request_failed",
                        "url": redact_url_query(url),
                        "error_type": type(exc).__name__,
                        "reason": "request_timeout" if isinstance(exc, TimeoutError) else "network_error",
                    }
                )
            if asset_kind in {"script", "worker", "manifest"}:
                record_client_asset(
                    {
                        "url": redact_url_query(url),
                        "host": host,
                        "asset_kind": "web_manifest"
                        if is_manifest
                        else "worker"
                        if asset_kind == "worker"
                        else "javascript",
                        "state": "request_failed",
                        "error_type": type(exc).__name__,
                    }
                )
            continue
        try:
            location = response.headers.get("Location") if response.headers else None
            headers = dict(response.headers.items()) if response.headers else {}
            if location and 300 <= status < 400:
                redirected = urldefrag(urljoin(url, location))[0]
                if profile_rows is not None:
                    profile_rows.append(
                        fingerprint_page(url=url, status=status, headers={**headers, "location": location}, html="")
                    )
                if _in_scope_url(redirected, policy, allowed_hosts):
                    add_endpoint(redirected, source="redirect")
                    redirect_key = _crawl_visit_key(redirected)
                    if follow_discovered_pages and redirect_key not in queued:
                        queue.append((redirected, "page"))
                        queued.add(redirect_key)
            content_type = str(response.headers.get("Content-Type", "")).lower() if response.headers else ""
            if not is_script and not is_manifest:
                add_endpoint(url, source="crawl", status=status, content_type=content_type or None)
            if status >= 400:
                if asset_kind in {"script", "worker", "manifest"}:
                    record_client_asset(
                        {
                            "url": redact_url_query(url),
                            "host": host,
                            "asset_kind": "web_manifest"
                            if is_manifest
                            else "worker"
                            if asset_kind == "worker"
                            else "javascript",
                            "state": "http_error",
                            "status": status,
                            "content_type": content_type,
                        }
                    )
                if profile_rows is not None:
                    profile_rows.append(fingerprint_page(url=url, status=status, headers=headers, html=""))
                continue
            if not any(kind in content_type for kind in ("html", "javascript", "json", "text/")):
                if asset_kind in {"script", "worker", "manifest"}:
                    record_client_asset(
                        {
                            "url": redact_url_query(url),
                            "host": host,
                            "asset_kind": "web_manifest"
                            if is_manifest
                            else "worker"
                            if asset_kind == "worker"
                            else "javascript",
                            "state": "unsupported_content_type",
                            "status": status,
                            "content_type": content_type,
                        }
                    )
                continue
            is_source_map = is_script and urlsplit(url).path.lower().endswith(".map")
            is_json = (
                "json" in content_type
                or urlsplit(url).path.lower().endswith((".json", "openapi", "swagger"))
                or is_source_map
                or is_manifest
            )
            is_html = "html" in content_type or "xhtml" in content_type
            parser = _SurfaceParser() if is_html and not is_script else None
            json_stream = tempfile.SpooledTemporaryFile(max_size=CRAWL_READ_CHUNK_BYTES) if is_json else None
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            preview = bytearray()
            script_tail = ""
            script_digest = hashlib.sha256() if is_script or is_manifest else None
            source_map_reference = None
            javascript_route_references: set[str] = set()
            javascript_api_references: dict[tuple[str, str], dict[str, Any]] = {}
            javascript_asset_references: dict[str, dict[str, Any]] = {}
            external_origins: set[str] = set()
            protocol_references: dict[str, dict[str, Any]] = {}
            client_sources = set()
            client_sinks = set()

            def add_javascript_route_reference(
                raw_route: str,
                method: str = "GET",
                kind: str = "path_string",
                body_params: list[str] | None = None,
                *,
                route_references: set[str] = javascript_route_references,
                api_references: dict[tuple[str, str], dict[str, Any]] = javascript_api_references,
            ) -> None:
                route = urldefrag(raw_route)[0]
                try:
                    scheme = urlsplit(route).scheme
                except ValueError:
                    return
                if scheme not in {"http", "https"} or not _in_scope_url(route, policy, allowed_hosts, method):
                    return
                add_endpoint(route, method, source="javascript", body_params=body_params)
                safe_route = redact_url_query(route)
                route_references.add(safe_route)
                api_references[(method.upper(), safe_route)] = {
                    "url": safe_route,
                    "method": method.upper(),
                    "kind": kind,
                    "state": "static_reference",
                }

            def add_external_origin(raw_url: str, *, origins: set[str] = external_origins) -> None:
                try:
                    parts = urlsplit(raw_url)
                    if parts.scheme.lower() not in {"http", "https", "ws", "wss"} or not parts.hostname:
                        return
                    host_value = parts.hostname.lower().rstrip(".")
                    if host_value not in allowed_hosts:
                        scheme = parts.scheme.lower()
                        port = f":{parts.port}" if parts.port else ""
                        origins.add(f"{scheme}://{host_value}{port}")
                except ValueError:
                    return

            def add_javascript_asset_reference(
                raw_asset: str,
                kind: str,
                *,
                asset_url: str = url,
                asset_references: dict[str, dict[str, Any]] = javascript_asset_references,
            ) -> None:
                try:
                    resolved = urldefrag(urljoin(asset_url, raw_asset.strip()))[0]
                    parts = urlsplit(resolved)
                except ValueError:
                    return
                if parts.scheme not in {"http", "https"} or not parts.hostname:
                    return
                if not _in_scope_url(resolved, policy, allowed_hosts):
                    add_external_origin(resolved)
                    return
                safe_asset = redact_url_query(resolved)
                asset_references[safe_asset] = {"url": safe_asset, "kind": kind}
                enqueue_asset(
                    resolved,
                    "worker" if kind in {"worker", "service_worker"} else "script",
                    parent_url=asset_url,
                )

            def add_websocket_reference(
                raw_socket: str,
                *,
                asset_url: str = url,
                references: dict[str, dict[str, Any]] = protocol_references,
            ) -> None:
                try:
                    resolved = urljoin(asset_url, raw_socket.strip())
                    parts = urlsplit(resolved)
                except ValueError:
                    return
                if parts.scheme.lower() in {"http", "https"}:
                    socket_scheme = "wss" if parts.scheme.lower() == "https" else "ws"
                    resolved = urlunsplit((socket_scheme, parts.netloc, parts.path, parts.query, ""))
                    parts = urlsplit(resolved)
                if parts.scheme.lower() not in {"ws", "wss"} or not parts.hostname:
                    return
                socket_host = parts.hostname.lower().rstrip(".")
                policy_url = f"https://{socket_host}{parts.path or '/'}"
                if socket_host not in allowed_hosts or not decide(policy, url=policy_url, method="GET").allowed:
                    add_external_origin(resolved)
                    return
                safe_url = redact_url_query(resolved)
                references[safe_url] = {
                    "url": safe_url,
                    "protocol": parts.scheme.lower(),
                    "state": "static_reference",
                }

            def analyze_javascript(
                text: str,
                *,
                asset_url: str = url,
                sources: set[str] = client_sources,
                sinks: set[str] = client_sinks,
            ) -> None:
                explicit_request_urls = set()
                for match in JS_REQUEST_RE.finditer(text):
                    method = str(match.group("axios_method") or "GET").upper()
                    request_tail = text[match.end() : match.end() + 4_000]
                    if method == "GET" and match.group("callee").lower() == "fetch":
                        method_match = re.search(
                            r"\bmethod\s*:\s*[\"']([A-Z]+)[\"']", request_tail[:320], re.IGNORECASE
                        )
                        if method_match:
                            method = method_match.group(1).upper()
                    body_match = JS_BODY_OBJECT_RE.search(request_tail)
                    if body_match is None and match.group("axios_method") in {"post", "put", "patch"}:
                        body_match = JS_INLINE_OBJECT_RE.search(request_tail)
                    body_params = []
                    if body_match:
                        for key_match in JS_OBJECT_KEY_RE.finditer(body_match.group("body")):
                            name = str(key_match.group("quoted") or key_match.group("plain") or "").strip()
                            if name and name not in body_params:
                                body_params.append(name)
                    request_url = urljoin(asset_url, match.group("url"))
                    explicit_request_urls.add(redact_url_query(request_url))
                    add_javascript_route_reference(
                        request_url,
                        method=method,
                        kind="request_constructor",
                        body_params=body_params,
                    )
                for match in JS_XHR_OPEN_RE.finditer(text):
                    request_url = urljoin(asset_url, match.group("url"))
                    explicit_request_urls.add(redact_url_query(request_url))
                    add_javascript_route_reference(
                        request_url,
                        method=match.group("method").upper(),
                        kind="xmlhttprequest_open",
                    )
                for match in API_ROUTE_RE.finditer(text):
                    route_url = urljoin(asset_url, match.group(1))
                    if redact_url_query(route_url) not in explicit_request_urls:
                        add_javascript_route_reference(route_url, kind="api_path_string")
                for match in JS_ASSET_REFERENCE_RE.finditer(text):
                    call = match.group(0).lower()
                    kind = (
                        "service_worker"
                        if "serviceworker.register" in call
                        else "worker"
                        if "worker" in call or "importscripts" in call
                        else "module_import"
                    )
                    add_javascript_asset_reference(match.group("url"), kind)
                for match in JS_WEBSOCKET_RE.finditer(text):
                    add_websocket_reference(match.group("url"))
                for match in JS_EXTERNAL_ORIGIN_RE.finditer(text):
                    add_external_origin(match.group(0).rstrip(".,;"))
                sources.update(name for name, pattern in JS_SOURCE_PATTERNS.items() if pattern.search(text))
                sinks.update(name for name, pattern in JS_SINK_PATTERNS.items() if pattern.search(text))

            manifest_fields: dict[str, str] = {}

            def add_manifest_routes(
                stream, *, asset_url: str = url, fields: dict[str, str] = manifest_fields
            ) -> set[str]:
                manifest_routes = set()
                try:
                    stream.seek(0)
                    for key, value in ijson.kvitems(stream, ""):
                        if key not in {"start_url", "scope"} or not isinstance(value, str):
                            continue
                        try:
                            candidate = urldefrag(urljoin(asset_url, value))[0]
                        except ValueError:
                            continue
                        if _in_scope_url(candidate, policy, allowed_hosts):
                            safe_candidate = redact_url_query(candidate)
                            fields[key] = safe_candidate
                            if key == "start_url":
                                add_endpoint(candidate, source="web_manifest")
                                manifest_routes.add(safe_candidate)
                except (OSError, ValueError, ijson.JSONError) as exc:
                    if crawl_diagnostics is not None:
                        crawl_diagnostics.append(
                            {
                                "kind": "web_manifest_parse_failed",
                                "url": redact_url_query(asset_url),
                                "error_type": type(exc).__name__,
                            }
                        )
                return manifest_routes

            response_bytes = 0
            try:
                while True:
                    chunk = response.read(CRAWL_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    response_bytes += len(chunk)
                    if len(preview) < CRAWL_FINGERPRINT_SAMPLE_BYTES:
                        preview.extend(chunk[: CRAWL_FINGERPRINT_SAMPLE_BYTES - len(preview)])
                    if json_stream is not None:
                        json_stream.write(chunk)
                    if script_digest is not None:
                        script_digest.update(chunk)
                    text_chunk = decoder.decode(chunk)
                    if parser is not None:
                        parser.feed(text_chunk)
                    if is_script and not is_source_map:
                        combined = script_tail + text_chunk
                        analyze_javascript(combined)
                        map_match = re.search(r"(?://[#@]|/\*[@#])\s*sourceMappingURL\s*=\s*([^\s*]+)", combined)
                        if map_match:
                            source_map_reference = map_match.group(1).rstrip("*/")
                        script_tail = combined[-4096:]
                final_text = decoder.decode(b"", final=True)
                if parser is not None and final_text:
                    parser.feed(final_text)
                if is_script and not is_source_map and final_text:
                    combined = script_tail + final_text
                    analyze_javascript(combined)
                    map_match = re.search(r"(?://[#@]|/\*[@#])\s*sourceMappingURL\s*=\s*([^\s*]+)", combined)
                    if map_match:
                        source_map_reference = map_match.group(1).rstrip("*/")
                if profile_rows is not None and not is_script and not is_manifest:
                    profile_rows.append(
                        fingerprint_page(
                            url=url,
                            status=status,
                            headers=headers,
                            html=preview.decode("utf-8", errors="replace"),
                        )
                    )
            except (OSError, ValueError) as exc:
                if json_stream is not None:
                    json_stream.close()
                if crawl_diagnostics is not None:
                    crawl_diagnostics.append(
                        {
                            "kind": "response_read_failed",
                            "url": redact_url_query(url),
                            "error_type": type(exc).__name__,
                            "bytes_read": response_bytes,
                        }
                    )
                if asset_kind in {"script", "worker", "manifest"}:
                    record_client_asset(
                        {
                            "url": redact_url_query(url),
                            "host": host,
                            "asset_kind": "web_manifest"
                            if is_manifest
                            else "worker"
                            if asset_kind == "worker"
                            else "javascript",
                            "state": "response_read_failed",
                            "status": status,
                            "error_type": type(exc).__name__,
                            "bytes_read": response_bytes,
                        }
                    )
                continue
        finally:
            try:
                response.close()
            except Exception:
                pass
            flush_surface("javascript_analysis" if is_script else "fallback_crawl")

        if is_script:
            source_map_url = None
            source_map_state = "not_referenced"
            if source_map_reference:
                if source_map_reference.startswith("data:"):
                    source_map_state = "inline"
                else:
                    candidate_map_url = urldefrag(urljoin(url, source_map_reference))[0]
                    if _in_scope_url(candidate_map_url, policy, allowed_hosts):
                        source_map_url = candidate_map_url
                        source_map_state = "queued"
                        map_key = _crawl_visit_key(candidate_map_url)
                        if map_key not in queued:
                            queue.append((candidate_map_url, "script"))
                            queued.add(map_key)
                    else:
                        source_map_state = "out_of_scope"
            if is_source_map and json_stream is not None:
                try:
                    json_stream.seek(0)
                    for source_content in ijson.items(json_stream, "sourcesContent.item"):
                        if not isinstance(source_content, str):
                            continue
                        analyze_javascript(source_content)
                except (OSError, ValueError, ijson.JSONError) as exc:
                    if crawl_diagnostics is not None:
                        crawl_diagnostics.append(
                            {
                                "kind": "source_map_parse_failed",
                                "url": redact_url_query(url),
                                "error_type": type(exc).__name__,
                            }
                        )
                finally:
                    json_stream.close()
            elif json_stream is not None:
                json_stream.close()
            if asset_kind in {"script", "worker"}:
                record_client_asset(
                    {
                        "url": redact_url_query(url),
                        "host": host,
                        "asset_kind": "worker" if asset_kind == "worker" else "javascript",
                        "state": "complete",
                        "status": status,
                        "content_type": content_type,
                        "bytes_read": response_bytes,
                        "sha256": script_digest.hexdigest() if script_digest is not None else None,
                        "source_map_state": source_map_state,
                        "source_map_url": redact_url_query(source_map_url) if source_map_url else None,
                        "is_source_map": is_source_map,
                        "referenced_by": sorted(asset_parent_by_key.get(_crawl_visit_key(url), set())),
                        "route_references": sorted(javascript_route_references),
                        "api_references": list(javascript_api_references.values()),
                        "asset_references": list(javascript_asset_references.values()),
                        "external_origins": sorted(external_origins),
                        "protocol_references": list(protocol_references.values()),
                        "client_sources": sorted(client_sources),
                        "client_sinks": sorted(client_sinks),
                        "route_reference_count": len(javascript_route_references),
                    }
                )
            flush_surface("javascript_analysis")
            continue
        # OpenAPI/Swagger JSON is executable surface inventory, not merely a
        # technology fingerprint. Import method/path/parameter names while
        # retaining the spec host as the authority; the scope check in
        # add_endpoint rejects any route that resolves outside this scan.
        if is_json and json_stream is not None:
            try:
                json_stream.seek(0)
                _add_openapi_routes(json_stream, url, policy, allowed_hosts, add_endpoint, crawl_diagnostics)
                if is_manifest:
                    manifest_routes = add_manifest_routes(json_stream)
                    record_client_asset(
                        {
                            "url": redact_url_query(url),
                            "host": host,
                            "asset_kind": "web_manifest",
                            "state": "complete",
                            "status": status,
                            "content_type": content_type,
                            "bytes_read": response_bytes,
                            "sha256": script_digest.hexdigest() if script_digest is not None else None,
                            **manifest_fields,
                            "route_references": sorted(manifest_routes),
                            "route_reference_count": len(manifest_routes),
                        }
                    )
            finally:
                json_stream.close()
        if not is_html:
            continue
        if parser is None:
            continue
        for link in parser.links:
            candidate = urldefrag(urljoin(url, link.strip()))[0]
            if not _in_scope_url(candidate, policy, allowed_hosts):
                continue
            add_endpoint(candidate, source="crawl")
            candidate_key = _crawl_visit_key(candidate)
            if follow_discovered_pages and candidate_key not in queued:
                queue.append((candidate, "page"))
                queued.add(candidate_key)
        for form in parser.forms:
            method = form.get("method") if form.get("method") in {"GET", "POST"} else "GET"
            action = urldefrag(urljoin(url, str(form.get("url") or url)))[0]
            fields = [str(name) for name in form.get("params") or [] if str(name).strip()]
            add_endpoint(
                action,
                method,
                source="form",
                params=fields if method == "GET" else None,
                body_params=fields if method == "POST" else None,
            )
        if follow_discovered_pages or fetch_script_assets:
            for raw_script in parser.scripts:
                enqueue_asset(raw_script, "script", parent_url=url)
            for raw_preload in parser.modulepreloads:
                enqueue_asset(raw_preload, "script", parent_url=url)
        for raw_manifest in parser.manifests:
            enqueue_asset(raw_manifest, "manifest", parent_url=url)
        flush_surface("fallback_crawl")

    if crawl_diagnostics is not None and (deferred_pages or deferred_assets):
        crawl_diagnostics.append(
            {
                "kind": "recon_deferred",
                "reason": "page or route-family sample budget reached",
                "fetched_pages": page_fetches,
                "fetched_assets": asset_fetches,
                "deferred_pages": deferred_pages,
                "deferred_assets": deferred_assets,
                "max_recon_pages": max_pages,
            }
        )
    return result


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _iter_lines(path: Path) -> Iterable[str]:
    """Stream a potentially large JSONL file without duplicating it in memory."""

    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            yield from handle
    except OSError:
        return


def _run_with_jsonl_progress(
    runner: Callable[..., subprocess.CompletedProcess[str]],
    *,
    output_path: Path,
    on_lines: Callable[[list[str]], None],
    argv: list[str],
    cwd: str,
    env: dict[str, str] | None,
    timeout: int,
    cancel_check: Callable[[], bool] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a JSONL-producing tool while forwarding complete records as written."""

    completed = threading.Event()
    outcome: dict[str, Any] = {}

    def invoke() -> None:
        try:
            outcome["result"] = runner(
                argv,
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except BaseException as exc:  # propagate the runner's original exception in the caller thread
            outcome["error"] = exc
        finally:
            completed.set()

    offset = 0
    pending = b""

    def read_new_lines(*, flush_partial: bool = False) -> None:
        nonlocal offset, pending
        try:
            size = output_path.stat().st_size
            if size < offset:
                offset = 0
                pending = b""
            with output_path.open("rb") as handle:
                handle.seek(offset)
                chunk = handle.read()
                offset = handle.tell()
        except OSError:
            chunk = b""
        if chunk:
            pending += chunk
        parts = pending.split(b"\n")
        pending = parts.pop() if parts else b""
        lines = [part.decode("utf-8", errors="replace").rstrip("\r") for part in parts if part.strip()]
        if flush_partial and pending.strip():
            lines.append(pending.decode("utf-8", errors="replace").rstrip("\r"))
            pending = b""
        if lines:
            on_lines(lines)

    if runner is subprocess.run and cancel_check is not None:
        if _recon_cancelled(cancel_check):
            raise ReconCancelled("Web recon was cancelled because its scan stopped.")
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=os.name == "posix",
        )
        started = time.monotonic()
        input_value = None
        while True:
            read_new_lines()
            if _recon_cancelled(cancel_check):
                _terminate_recon_process(process)
                read_new_lines(flush_partial=True)
                raise ReconCancelled("Web recon was cancelled because its scan stopped.")
            remaining = timeout - (time.monotonic() - started)
            if remaining <= 0:
                _terminate_recon_process(process)
                read_new_lines(flush_partial=True)
                raise subprocess.TimeoutExpired(argv, timeout)
            try:
                stdout, stderr = process.communicate(input=input_value, timeout=min(0.2, remaining))
                read_new_lines(flush_partial=True)
                return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                input_value = None

    process_thread = threading.Thread(target=invoke, name="open-kritt-recon-jsonl", daemon=True)
    process_thread.start()
    while not completed.wait(0.2):
        read_new_lines()
        if _recon_cancelled(cancel_check):
            raise ReconCancelled("Web recon was cancelled because its scan stopped.")
    read_new_lines(flush_partial=True)
    process_thread.join()
    if "error" in outcome:
        raise outcome["error"]
    return outcome["result"]


def run_recon(
    *,
    workspace_dir: str | Path,
    scan: dict[str, Any],
    policy: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    timeout_seconds: int = RECON_TIMEOUT_SECONDS,
    port_scan: bool = False,
    auth_profiles: list[dict[str, Any]] | None = None,
    data_dir: str | Path | None = None,
    scan_id: int | None = None,
    allow_auth_origin: Callable[[str], bool] | None = None,
    action_decider: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    phase_callback: Callable[[str, dict[str, Any]], None] | None = None,
    surface_callback: Callable[[str, list[dict[str, Any]], list[dict[str, Any]]], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    target_headers_by_host: dict[str, dict[str, str]] | None = None,
) -> ReconResult:
    """Run the plan inside a prepared target workspace and parse the output."""

    root = Path(workspace_dir)
    recon_dir = root / "recon"
    recon_dir.mkdir(parents=True, exist_ok=True)
    effective_policy = policy if isinstance(policy, dict) and policy else policy_from_scan(scan)
    spec = scan.get("target_spec")
    if isinstance(spec, str):
        try:
            spec = json.loads(spec)
        except json.JSONDecodeError:
            spec = {}
    spec = spec if isinstance(spec, dict) else {}
    hosts = scope_targets(scan, effective_policy)
    wildcard_roots = wildcard_scope_roots(effective_policy)
    subdomain_candidate_limit = _subdomain_candidate_limit(env)
    subdomain_wordlist, subdomain_wordlist_metadata = _load_subdomain_wordlist(data_dir, env)
    start_urls = [str(url) for url in spec.get("start_urls") or [] if str(url).strip()]
    result = ReconResult()
    emitted_target_observations: set[tuple[str, str, str]] = set()
    emitted_endpoint_observations: set[tuple[str, str, str, str, str, str, str]] = set()

    def progress(phase: str, outcome: dict[str, Any]) -> None:
        if _recon_cancelled(cancel_check):
            raise ReconCancelled("Web recon was cancelled because its scan stopped.")
        if phase_callback:
            phase_callback(phase, outcome)

    def ensure_active() -> None:
        if _recon_cancelled(cancel_check):
            raise ReconCancelled("Web recon was cancelled because its scan stopped.")

    scope_hosts_in_policy = effective_policy.get("hosts") or []
    context_inventory = spec.get("context_inventory") if isinstance(spec.get("context_inventory"), dict) else {}
    program_rules = spec.get("program_rules") or spec.get("bounty_program_rules")
    prior_findings = spec.get("prior_findings") or spec.get("known_findings")
    progress(
        "authorization_and_prior_knowledge",
        {
            "state": "complete",
            "attackable_hosts": len(hosts),
            "wildcard_roots": len(wildcard_roots),
            "protected_urls": len(effective_policy.get("protected_urls") or []),
            "scope_mode": str(effective_policy.get("mode") or "standard"),
            "allow_destructive": bool(effective_policy.get("allow_destructive")),
            "rate_limit_rps": effective_policy.get("rate_limit_rps"),
            "identities": len(auth_profiles or []),
            "controlled_objects": len(spec.get("controlled_test_objects") or []),
            "operator_context_files": len(context_inventory.get("files") or []),
            "program_rules": "supplied" if program_rules else "not_supplied",
            "prior_findings": len(prior_findings) if isinstance(prior_findings, list) else "not_supplied",
            "excluded_paths": len(spec.get("excluded_paths") or []),
            "scope_entries": len(scope_hosts_in_policy),
        },
    )

    def emit_surface(stage: str, rows: list[dict[str, Any]]) -> None:
        """Checkpoint discovered routes before later recon stages finish."""

        if not surface_callback or not rows:
            return
        target_rows: dict[str, dict[str, Any]] = {}
        for item in result.targets:
            value = normalize_host(item.get("value"))
            if value:
                target_rows[value] = {**item, "value": value}
        route_rows: dict[tuple[str, str], dict[str, Any]] = {}
        active_host_set = set(active_hosts)
        for row in rows:
            endpoint = endpoints_from_urls([row], source=str(row.get("source") or "recon"))
            for item in endpoint:
                host = normalize_host(item.get("host"))
                if not host or host not in active_host_set:
                    continue
                decision = decide(effective_policy, url=str(item.get("url") or ""), method=item.get("method") or "GET")
                if not decision.allowed or decision.state != "attackable":
                    continue
                if host not in target_rows:
                    target_rows[host] = {"value": host, "state": "attackable", "source": "recon"}
                key = (str(item.get("method") or "GET").upper(), str(item.get("url") or ""))
                current = route_rows.get(key)
                if current is None:
                    route_rows[key] = item
                    continue
                current_sources = {str(value) for value in str(current.get("source") or "").split(",") if value}
                current_sources.update(str(value) for value in str(item.get("source") or "").split(",") if value)
                current["source"] = ",".join(sorted(current_sources))
                for key_name in ("params", "body_params", "workflow_hints", "auth_profiles"):
                    current[key_name] = list(
                        dict.fromkeys([*(current.get(key_name) or []), *(item.get(key_name) or [])])
                    )
                current["content_type"] = current.get("content_type") or item.get("content_type")
                current["response_status"] = item.get("response_status") or current.get("response_status")
        if route_rows:
            checkpoint_targets = []
            for target in target_rows.values():
                value = str(target.get("value") or "").lower()
                source = str(target.get("source") or "recon")
                state = str(target.get("state") or "candidate")
                if not value:
                    continue
                new_sources = []
                for source_name in source.split(","):
                    source_name = source_name.strip()
                    source_signature = (value, source_name, state)
                    if source_name and source_signature not in emitted_target_observations:
                        emitted_target_observations.add(source_signature)
                        new_sources.append(source_name)
                checkpoint_targets.append({**target, "_observation_sources": new_sources})

            checkpoint_routes = []
            for route_key, endpoint in route_rows.items():
                source_names = [
                    item.strip() for item in str(endpoint.get("source") or "recon").split(",") if item.strip()
                ]
                status = str(endpoint.get("response_status") or "")
                content_type = str(endpoint.get("content_type") or "").split(";", 1)[0].lower()
                host = str(endpoint.get("host") or "").lower()
                decision = decide(
                    effective_policy,
                    url=str(endpoint.get("url") or ""),
                    method=str(endpoint.get("method") or "GET"),
                )
                new_sources = []
                for source_name in source_names:
                    signature = (*route_key, host, source_name, status, content_type, decision.state)
                    if signature not in emitted_endpoint_observations:
                        emitted_endpoint_observations.add(signature)
                        new_sources.append(source_name)
                checkpoint_routes.append({**endpoint, "_observation_sources": new_sources})
            surface_callback(stage, checkpoint_targets, checkpoint_routes)

    if not hosts and not wildcard_roots:
        result.skipped.append({"tool": "recon", "reason": "no attackable hosts in scope"})
        progress("reachability", {"state": "failed", "reason": "no_attackable_hosts"})
        _write_summary(recon_dir, result)
        return result
    result.targets.extend({"value": host, "state": "attackable", "source": "scope"} for host in hosts)
    partial_route_rows: list[dict[str, Any]] = [
        {"url": url, "method": "GET", "source": "target"}
        for url in start_urls
        if _in_scope_url(url, effective_policy, set(hosts), "GET")
    ]
    partial_route_rows.extend(
        {**row, "source": row.get("source") or "context"}
        for row in spec.get("context_endpoints") or []
        if isinstance(row, dict) and str(row.get("url") or "").strip()
    )

    # Prepared workspaces can be reused. Preserve prior command outputs under
    # recon/history before starting a new attempt; a retry must never erase
    # already captured recon evidence.
    history_dir = recon_dir / "history"
    for filename in (
        "hosts.txt",
        "roots.txt",
        "urls.txt",
        "subdomains.txt",
        "subdomain-candidates.txt",
        "wildcard-controls.txt",
        "subdomain-candidate-results.jsonl",
        "dns.jsonl",
        "http.jsonl",
        "crawl.jsonl",
        "historical_urls.jsonl",
        "ports.txt",
    ):
        output_path = recon_dir / filename
        if output_path.is_file() and output_path.stat().st_size:
            history_dir.mkdir(parents=True, exist_ok=True)
            output_path.replace(history_dir / f"{time.time_ns()}-{filename}")
        output_path.write_text("", encoding="utf-8")

    active_hosts = list(hosts)
    emit_surface("target_intake", partial_route_rows)
    historical_rows: list[dict[str, Any]] = []
    historical_keys: set[str] = set()
    subdomain_candidates: list[dict[str, Any]] = []
    candidate_hosts_for_http: list[str] = []
    candidate_hosts_dns_reserved: list[str] = []
    wildcard_control_hosts: list[str] = []
    candidate_budget_result: dict[str, Any] = {"state": "not_started"}
    candidate_dns: dict[str, dict[str, list[str]]] = {}
    candidate_http_rows: list[dict[str, Any]] = []
    candidate_hosts_promoted: set[str] = set()
    candidate_inventory_path = recon_dir / "subdomain-candidate-results.jsonl"
    historical_file = recon_dir / "historical_urls.jsonl"
    (recon_dir / "hosts.txt").write_text("\n".join(active_hosts) + ("\n" if active_hosts else ""), encoding="utf-8")
    (recon_dir / "roots.txt").write_text("\n".join(wildcard_roots) + ("\n" if wildcard_roots else ""), encoding="utf-8")
    historical_file.write_text("", encoding="utf-8")

    def ingest_subfinder_lines(lines: Iterable[str]) -> tuple[list[str], int]:
        nonlocal discovered_in_scope, excluded_discovered
        parsed_hosts = parse_subfinder_lines(lines)
        accepted = 0
        for raw_host in parsed_hosts:
            host = normalize_host(raw_host)
            if not host or host in active_hosts:
                continue
            decision = decide(effective_policy, host=host, method="GET")
            if not decision.allowed or decision.state != "attackable":
                excluded_discovered += 1
                continue
            active_hosts.append(host)
            discovered_in_scope += 1
            accepted += 1
            result.targets.append({"value": host, "state": "attackable", "source": "wildcard_scope"})
            # Checkpoint each accepted host so later tool failures or restarts
            # cannot discard names already proven inside the authorized wildcard.
            temporary_hosts = recon_dir / "hosts.txt.tmp"
            temporary_hosts.write_text("\n".join(active_hosts) + "\n", encoding="utf-8")
            temporary_hosts.replace(recon_dir / "hosts.txt")
            root_route = {"url": f"https://{host}/", "method": "GET", "source": "wildcard_scope"}
            partial_route_rows.append(root_route)
            emit_surface("subdomain_enumeration", [root_route])
            if phase_callback:
                phase_callback(
                    "subdomain_enumeration",
                    {
                        "state": "running",
                        "checkpoint_targets": [result.targets[-1]],
                        "discovered_in_scope": discovered_in_scope,
                        "excluded_by_scope": excluded_discovered,
                    },
                )
        return parsed_hosts, accepted

    def ingest_gau_lines(lines: Iterable[str]) -> dict[str, int]:
        parsed_rows = parse_gau_jsonl(lines)
        accepted_urls = 0
        excluded_urls = 0
        hosts_before = set(active_hosts)
        with historical_file.open("a", encoding="utf-8") as handle:
            for row in parsed_rows:
                url = str(row.get("url") or "")
                host = host_from_url(url)
                if not host:
                    excluded_urls += 1
                    continue
                if host not in active_hosts:
                    ingest_subfinder_lines([host])
                if host not in active_hosts or not _in_scope_url(url, effective_policy, set(active_hosts)):
                    excluded_urls += 1
                    continue
                if _is_static_asset(url) or url in historical_keys:
                    continue
                safe_row = {"url": redact_url_query(url), "method": "GET", "source": "historical_archive"}
                historical_keys.add(safe_row["url"])
                historical_rows.append(safe_row)
                partial_route_rows.append(safe_row)
                handle.write(json.dumps(safe_row, ensure_ascii=False) + "\n")
                handle.flush()
                accepted_urls += 1
        return {
            "parsed_urls": len(parsed_rows),
            "accepted_urls": accepted_urls,
            "excluded_urls": excluded_urls,
            "new_hosts": len(set(active_hosts) - hosts_before),
        }

    progress(
        "reachability",
        {"state": "running", "hosts": len(hosts), "wildcard_roots": len(wildcard_roots)},
    )
    steps, skipped = recon_plan(
        kind=str(scan.get("target_kind") or "web_app"),
        hosts=hosts,
        start_urls=start_urls,
        policy=effective_policy,
        wildcard_roots=wildcard_roots,
        env=env,
        port_scan=port_scan,
    )
    result.skipped.extend(skipped)
    skipped_tools = {item.get("tool") for item in skipped}
    tool_outcomes: dict[str, dict[str, Any]] = {}
    discovered_in_scope = 0
    excluded_discovered = 0
    if wildcard_roots:
        progress("subdomain_enumeration", {"state": "running", "roots": len(wildcard_roots)})

    observed_crawl_keys: set[tuple[str, str]] = set()

    def checkpoint_crawl_lines(lines: list[str]) -> None:
        ensure_active()
        rows = parse_katana_jsonl(lines)
        fresh_rows: list[dict[str, Any]] = []
        for row in rows:
            normalized = endpoints_from_urls([row], source="crawl")
            if not normalized:
                continue
            endpoint = normalized[0]
            host = str(endpoint.get("host") or "")
            if host not in active_hosts or not _in_scope_url(
                str(endpoint.get("url") or ""),
                effective_policy,
                set(active_hosts),
                str(endpoint.get("method") or "GET"),
            ):
                continue
            key = (str(endpoint.get("method") or "GET").upper(), str(endpoint.get("url") or ""))
            if key in observed_crawl_keys:
                continue
            observed_crawl_keys.add(key)
            fresh_rows.append({**row, **endpoint})
        if not fresh_rows:
            return
        partial_route_rows.extend(fresh_rows)
        emit_surface("route_crawl", fresh_rows)
        progress(
            "route_crawl",
            {
                "state": "running",
                "routes": len(observed_crawl_keys),
                "hosts": len({str(row.get("host") or "") for row in fresh_rows}),
                "hosts_expected": len(active_hosts),
            },
        )

    for step in steps:
        ensure_active()
        gau_temp = None
        gau_output_path: Path | None = None
        step_argv = list(step.argv)
        if step.name in {"dnsx", "httpx", "naabu"}:
            if step.name == "dnsx" and wildcard_roots and candidate_budget_result.get("state") == "not_started":
                candidate_budget_result = {"state": "pending", "generated": 0, "dns_reserved": 0}
                subdomain_candidates = generate_subdomain_candidates(
                    wildcard_roots,
                    active_hosts,
                    limit=subdomain_candidate_limit,
                    extra_labels=subdomain_wordlist,
                )
                candidate_budget_result["generated"] = len(subdomain_candidates)
                candidate_budget_result["wordlist_labels"] = len(subdomain_wordlist)
                if not data_dir or scan_id is None:
                    candidate_budget_result.update({"state": "blocked", "reason": "shared request ledger is unavailable"})
                    for row in subdomain_candidates:
                        row["state"] = "not_checked_budget"
                        row["reason"] = "Shared request ledger was unavailable; candidate requests were not sent."
                else:
                    max_requests = effective_policy.get("max_total_requests")
                    max_requests = max_requests if isinstance(max_requests, int) and not isinstance(max_requests, bool) else None
                    reserved: list[str] = []
                    control_reserved: list[str] = []
                    try:
                        ledger = RequestBudgetLedger(
                            Path(data_dir) / "request-budget-ledgers" / str(int(scan_id)) / "request-budget.sqlite"
                        )
                        remaining = ledger.snapshot(max_requests).get("remaining")
                        all_candidate_roots = list(dict.fromkeys(row["root"] for row in subdomain_candidates))
                        roots_for_controls = all_candidate_roots[:4]
                        if remaining is not None:
                            roots_for_controls = roots_for_controls[: max(0, min(4, (remaining - 5) // 4))]
                        budget_candidates = [
                            row for row in subdomain_candidates if row["root"] in set(roots_for_controls)
                        ]
                        wildcard_control_hosts = [
                            f"pah-control-{secrets.token_hex(6)}.{root}"
                            for root in roots_for_controls
                            for _ in range(3)
                        ]
                        reserve_dns: list[tuple[str, str]] = [(host, "wildcard_control") for host in wildcard_control_hosts]
                        candidate_allowance = len(budget_candidates)
                        if remaining is not None:
                            reserve_control_count = len(wildcard_control_hosts)
                            leave_for_http = max(5, int(remaining * 0.2))
                            candidate_allowance = max(0, min(candidate_allowance, remaining - reserve_control_count - leave_for_http))
                        reserve_dns.extend(
                            (str(row["host"]), "candidate") for row in budget_candidates[:candidate_allowance]
                        )
                        reserved: list[str] = []
                        control_reserved: list[str] = []
                        for host, kind in reserve_dns:
                            ensure_active()
                            allowed, _total, reason = ledger.reserve(
                                host,
                                rate_limit_rps=float(effective_policy.get("rate_limit_rps") or 5),
                                max_requests=max_requests,
                                cancel_check=cancel_check,
                            )
                            if not allowed:
                                candidate_budget_result.update({"state": "partial", "reason": reason or "request budget reached"})
                                break
                            if kind == "wildcard_control":
                                control_reserved.append(host)
                            else:
                                reserved.append(host)
                        candidate_hosts_for_http = reserved
                        candidate_hosts_dns_reserved = list(reserved)
                        wildcard_control_hosts = control_reserved
                        candidate_budget_result.update(
                            {
                                "state": "reserved" if len(reserved) == candidate_allowance else "partial",
                                "dns_reserved": len(reserved) + len(control_reserved),
                                "wildcard_controls_reserved": len(control_reserved),
                                "candidate_names_reserved": len(reserved),
                            }
                        )
                        if not subdomain_candidates:
                            candidate_budget_result.update(
                                {
                                    "state": "no_candidates",
                                    "reason": "No bounded names were available for the selected wildcard roots.",
                                }
                            )
                        elif not reserved:
                            candidate_budget_result.update(
                                {
                                    "state": "budget_blocked",
                                    "reason": "The remaining request budget could not reserve a candidate plus wildcard controls.",
                                }
                            )
                        reserved_set = set(reserved)
                        for row in subdomain_candidates:
                            if row["host"] not in reserved_set:
                                row["state"] = "not_checked_budget"
                                row["reason"] = "Candidate was retained for review but could not be reserved under the current scan budget."
                    except (OSError, ValueError, sqlite3.Error) as exc:
                        candidate_budget_result.update({"state": "blocked", "reason": f"shared DNS budget unavailable: {type(exc).__name__}"})
                        candidate_hosts_for_http = []
                        candidate_hosts_dns_reserved = []
                        wildcard_control_hosts = []
                        for row in subdomain_candidates:
                            row["state"] = "not_checked_budget"
                            row["reason"] = "Shared request ledger was unavailable; candidate requests were not sent."
            input_hosts = list(active_hosts)
            if step.name == "dnsx":
                input_hosts.extend(candidate_hosts_dns_reserved)
                input_hosts.extend(wildcard_control_hosts)
                (recon_dir / "subdomain-candidates.txt").write_text(
                    "\n".join(row["host"] for row in subdomain_candidates)
                    + ("\n" if subdomain_candidates else ""),
                    encoding="utf-8",
                )
                (recon_dir / "wildcard-controls.txt").write_text(
                    "\n".join(wildcard_control_hosts) + ("\n" if wildcard_control_hosts else ""),
                    encoding="utf-8",
                )
            elif step.name == "httpx":
                input_hosts.extend(candidate_hosts_for_http)
                input_hosts.extend(wildcard_control_hosts)
            input_hosts = list(dict.fromkeys(input_hosts))
            (recon_dir / "hosts.txt").write_text("\n".join(input_hosts) + ("\n" if input_hosts else ""), encoding="utf-8")
            if not input_hosts:
                tool_outcomes[step.name] = {"state": "skipped", "reason": "no in-scope or budget-reserved hosts"}
                continue
        if step.name == "katana":
            crawl_urls = [
                url for url in start_urls if scope_state(effective_policy, host_from_url(url)) == "attackable"
            ]
            for host in active_hosts:
                url = f"https://{host}/"
                if not any(host_from_url(existing) == host for existing in crawl_urls):
                    crawl_urls.append(url)
            (recon_dir / "urls.txt").write_text(
                "\n".join(redact_url_query(url) for url in crawl_urls) + ("\n" if crawl_urls else ""),
                encoding="utf-8",
            )
            if not crawl_urls:
                tool_outcomes[step.name] = {"state": "skipped", "reason": "no in-scope start URLs"}
                continue
        started = time.monotonic()
        step_env = env
        if step.name in {"subfinder", "gau"}:
            # Passive providers are not target traffic. Strip the per-scan
            # scope proxy so third-party archive requests are not rejected or
            # mistaken for requests to the assessed hosts.
            step_env = dict(env or {})
            for proxy_key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                step_env.pop(proxy_key, None)
        if step.name == "gau":
            gau_temp = tempfile.TemporaryDirectory(prefix="open-kritt-gau-")
            gau_output_path = Path(gau_temp.name) / "urls.jsonl"
            flag_insert_at = step_argv.index("--json") + 1
            step_argv[flag_insert_at:flag_insert_at] = ["--o", str(gau_output_path)]
            step_env = dict(step_env or {})
            step_env["HOME"] = gau_temp.name
            step_env["XDG_CONFIG_HOME"] = str(Path(gau_temp.name) / ".config")
        step_timeout = min(timeout_seconds, 60) if step.name == "katana" else timeout_seconds
        try:
            if step.name == "katana" and surface_callback:
                progress(
                    "route_crawl",
                    {"state": "running", "routes": len(observed_crawl_keys), "hosts_expected": len(active_hosts)},
                )
                completed = _run_with_jsonl_progress(
                    runner,
                    output_path=root / step.output,
                    on_lines=checkpoint_crawl_lines,
                    argv=step_argv,
                    cwd=str(root),
                    env=step_env,
                    timeout=step_timeout,
                    cancel_check=cancel_check,
                )
            else:
                completed = (
                    _run_cancellable_recon_command(
                        step_argv,
                        cwd=str(root),
                        env=step_env,
                        timeout=step_timeout,
                        cancel_check=cancel_check,
                    )
                    if runner is subprocess.run and cancel_check is not None
                    else runner(
                        step_argv,
                        cwd=str(root),
                        env=step_env,
                        capture_output=True,
                        text=True,
                        timeout=step_timeout,
                        check=False,
                    )
                )
            ensure_active()
        except (OSError, subprocess.TimeoutExpired) as exc:
            safe_error = _safe_diagnostic(exc)
            result.errors.append(f"{step.name}: {safe_error}")
            duration_ms = int((time.monotonic() - started) * 1000)
            output_name = step.output
            output_path = gau_output_path if step.name == "gau" else root / output_name if output_name else None
            output_lines = _read_lines(output_path) if output_path else []
            raw_stdout = getattr(exc, "stdout", None) or ""
            if isinstance(raw_stdout, bytes):
                raw_stdout = raw_stdout.decode("utf-8", "replace")
            stdout_lines = str(raw_stdout).splitlines()
            attempt_record: dict[str, Any] = {
                "attempt": 1,
                "command": step_argv,
                "output_file": output_name,
                "output_file_lines": len(output_lines),
                "stdout_lines": len(stdout_lines),
                "duration_ms": duration_ms,
                "exit_code": 124 if isinstance(exc, subprocess.TimeoutExpired) else None,
                "error": safe_error,
            }
            tool_outcomes[step.name] = {
                "state": "failed",
                "reason": _safe_diagnostic(exc, limit=240),
                "command": step_argv,
                "output_file": output_name,
                "output_file_lines": len(output_lines),
                "stdout_lines": len(stdout_lines),
                "duration_ms": duration_ms,
                "exit_code": attempt_record["exit_code"],
                "attempts": [attempt_record],
            }
            if step.name == "subfinder":
                parsed_hosts, accepted = ingest_subfinder_lines([*output_lines, *stdout_lines])
                tool_outcomes[step.name].update(
                    {
                        "mode": "passive_only",
                        "sources": ["all_available_passive_sources"],
                        "parsed_hosts": len(parsed_hosts),
                        "accepted_in_scope_hosts": accepted,
                    }
                )
            elif step.name == "gau":
                archive_metrics = ingest_gau_lines([*output_lines, *stdout_lines])
                tool_outcomes[step.name].update(
                    {
                        "mode": "passive_archive_only",
                        "providers": ["wayback", "commoncrawl", "otx", "urlscan"],
                        "output_file": "recon/historical_urls.jsonl",
                        "stdout_lines": len(stdout_lines),
                        **archive_metrics,
                    }
                )
                emit_surface("historical_urls", partial_route_rows)
                progress(
                    "historical_urls",
                    {
                        "state": "partial" if archive_metrics["accepted_urls"] else "failed",
                        "routes": len(historical_rows),
                        "new_hosts": archive_metrics["new_hosts"],
                        "reason": _safe_diagnostic(exc, limit=240),
                    },
                )
            if gau_temp is not None:
                gau_temp.cleanup()
            continue
        result.executed.append(step.name)
        tool_outcomes[step.name] = {
            "state": "complete" if completed.returncode == 0 else "failed",
            "command": step_argv,
            "exit_code": int(completed.returncode),
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
        if step.name == "subfinder":
            tool_outcomes[step.name]["mode"] = "passive_only"
            tool_outcomes[step.name]["sources"] = ["all_available_passive_sources"]
        elif step.name == "gau":
            output_lines = _read_lines(gau_output_path) if gau_output_path else []
            stdout_lines = (completed.stdout or "").splitlines()
            archive_metrics = ingest_gau_lines([*output_lines, *stdout_lines])
            tool_outcomes[step.name].update(
                {
                    "mode": "passive_archive_only",
                    "providers": ["wayback", "commoncrawl", "otx", "urlscan"],
                    "output_file": "recon/historical_urls.jsonl",
                    "output_file_lines": len(output_lines),
                    "stdout_lines": len(stdout_lines),
                    **archive_metrics,
                    "state": "complete"
                    if completed.returncode == 0 and archive_metrics["accepted_urls"]
                    else "no_observations"
                    if completed.returncode == 0
                    else "partial"
                    if archive_metrics["accepted_urls"]
                    else "failed",
                }
            )
            if completed.returncode == 0 and not archive_metrics["accepted_urls"]:
                tool_outcomes[step.name]["reason"] = "Archive providers returned no in-scope dynamic URLs."
            if gau_temp is not None:
                gau_temp.cleanup()
            emit_surface("historical_urls", partial_route_rows)
            progress(
                "historical_urls",
                {
                    "state": tool_outcomes[step.name]["state"],
                    "routes": len(historical_rows),
                    "new_hosts": archive_metrics["new_hosts"],
                    **(
                        {"reason": tool_outcomes[step.name]["reason"]} if tool_outcomes[step.name].get("reason") else {}
                    ),
                },
            )
        if completed.returncode != 0:
            detail = (
                _safe_diagnostic(completed.stderr.strip()) if completed.stderr else f"exit code {completed.returncode}"
            )
            result.errors.append(f"{step.name}: {detail}")
            tool_outcomes[step.name]["reason"] = _safe_diagnostic(detail, limit=400)
        if time.monotonic() - started > timeout_seconds:
            result.errors.append(f"{step.name}: exceeded {timeout_seconds}s")
            tool_outcomes[step.name]["state"] = "failed"
            tool_outcomes[step.name]["reason"] = f"exceeded {timeout_seconds}s"

        if step.name == "subfinder":
            # Subfinder versions/data sources can emit useful partial results
            # before returning non-zero, and some wrappers capture stdout
            # instead of honoring -o. Merge both channels and deduplicate.
            output_lines = _read_lines(recon_dir / "subdomains.txt")
            stdout_lines = (completed.stdout or "").splitlines()
            parsed_hosts, accepted = ingest_subfinder_lines([*output_lines, *stdout_lines])
            first_attempt = {
                "attempt": 1,
                "command": list(step.argv),
                "output_file": "recon/subdomains.txt",
                "output_file_lines": len(output_lines),
                "stdout_lines": len(stdout_lines),
                "parsed_hosts": len(parsed_hosts),
                "accepted_in_scope_hosts": accepted,
                "exit_code": int(completed.returncode),
                "duration_ms": int((time.monotonic() - started) * 1000),
            }
            attempts = [first_attempt]
            total_file_lines = len(output_lines)
            total_stdout_lines = len(stdout_lines)
            total_parsed = len(parsed_hosts)
            total_accepted = accepted
            last_exit_code = int(completed.returncode)
            total_duration_ms = first_attempt["duration_ms"]
            # Retry once when the first passive query yielded no authorized
            # hosts. This distinguishes a truly empty observation from a
            # transient source/wrapper failure without turning recon into an
            # unbounded retry loop.
            if accepted == 0 or completed.returncode != 0:
                retry_output = "recon/subdomains-retry.txt"
                (root / retry_output).write_text("", encoding="utf-8")
                retry_argv = list(step.argv)
                output_arg = retry_argv.index("-o") + 1
                retry_argv[output_arg] = retry_output
                retry_started = time.monotonic()
                try:
                    retried = (
                        _run_cancellable_recon_command(
                            retry_argv,
                            cwd=str(root),
                            env=step_env,
                            timeout=min(timeout_seconds, 60),
                            cancel_check=cancel_check,
                        )
                        if runner is subprocess.run and cancel_check is not None
                        else runner(
                            retry_argv,
                            cwd=str(root),
                            env=step_env,
                            capture_output=True,
                            text=True,
                            timeout=min(timeout_seconds, 60),
                            check=False,
                        )
                    )
                    ensure_active()
                    retry_file_lines = _read_lines(root / retry_output)
                    retry_stdout_lines = (retried.stdout or "").splitlines()
                    retry_hosts, retry_accepted = ingest_subfinder_lines([*retry_file_lines, *retry_stdout_lines])
                    retry_duration_ms = int((time.monotonic() - retry_started) * 1000)
                    attempts.append(
                        {
                            "attempt": 2,
                            "command": retry_argv,
                            "output_file": retry_output,
                            "output_file_lines": len(retry_file_lines),
                            "stdout_lines": len(retry_stdout_lines),
                            "parsed_hosts": len(retry_hosts),
                            "accepted_in_scope_hosts": retry_accepted,
                            "exit_code": int(retried.returncode),
                            "duration_ms": retry_duration_ms,
                        }
                    )
                    total_file_lines += len(retry_file_lines)
                    total_stdout_lines += len(retry_stdout_lines)
                    total_parsed += len(retry_hosts)
                    total_accepted += retry_accepted
                    last_exit_code = int(retried.returncode)
                    total_duration_ms += retry_duration_ms
                    if retried.returncode != 0:
                        detail = (
                            _safe_diagnostic(retried.stderr.strip())
                            if retried.stderr
                            else f"exit code {retried.returncode}"
                        )
                        result.errors.append(f"subfinder retry: {detail}")
                except (OSError, subprocess.TimeoutExpired) as exc:
                    retry_duration_ms = int((time.monotonic() - retry_started) * 1000)
                    retry_file_lines = _read_lines(root / retry_output)
                    raw_retry_stdout = getattr(exc, "stdout", None) or ""
                    if isinstance(raw_retry_stdout, bytes):
                        raw_retry_stdout = raw_retry_stdout.decode("utf-8", "replace")
                    retry_stdout_lines = str(raw_retry_stdout).splitlines()
                    retry_hosts, retry_accepted = ingest_subfinder_lines([*retry_file_lines, *retry_stdout_lines])
                    attempts.append(
                        {
                            "attempt": 2,
                            "command": retry_argv,
                            "output_file": retry_output,
                            "output_file_lines": len(retry_file_lines),
                            "stdout_lines": len(retry_stdout_lines),
                            "parsed_hosts": len(retry_hosts),
                            "accepted_in_scope_hosts": retry_accepted,
                            "exit_code": 124 if isinstance(exc, subprocess.TimeoutExpired) else None,
                            "duration_ms": retry_duration_ms,
                            "error": _safe_diagnostic(exc),
                        }
                    )
                    total_file_lines += len(retry_file_lines)
                    total_stdout_lines += len(retry_stdout_lines)
                    total_parsed += len(retry_hosts)
                    total_accepted += retry_accepted
                    total_duration_ms += retry_duration_ms
                    result.errors.append(f"subfinder retry: {_safe_diagnostic(exc)}")
            final_state = "complete" if last_exit_code == 0 else "failed"
            tool_outcomes[step.name].update(
                {
                    "output_file": "recon/subdomains.txt",
                    "output_file_lines": total_file_lines,
                    "stdout_lines": total_stdout_lines,
                    "parsed_hosts": total_parsed,
                    "accepted_in_scope_hosts": total_accepted,
                    "exit_code": last_exit_code,
                    "duration_ms": total_duration_ms,
                    "attempts": attempts,
                    "state": final_state,
                }
            )
            if completed.returncode != 0 and parsed_hosts:
                tool_outcomes[step.name]["partial_output"] = True
            if len(attempts) > 1:
                tool_outcomes[step.name]["retried_first_pass"] = True
        elif step.name == "dnsx":
            candidate_dns = parse_dnsx_jsonl(_read_lines(recon_dir / "dns.jsonl"))
            resolved_candidates: list[str] = []
            for candidate in subdomain_candidates:
                host = str(candidate["host"])
                if host not in candidate_hosts_dns_reserved:
                    continue
                dns_row = candidate_dns.get(host)
                fingerprint = _dns_fingerprint(dns_row)
                root_controls = [
                    control
                    for control in wildcard_control_hosts
                    if control.endswith(f".{candidate['root']}")
                ]
                answered_controls = [control for control in root_controls if candidate_dns.get(control)]
                control_fingerprints = [
                    _dns_fingerprint(candidate_dns[control])
                    for control in answered_controls
                    if _dns_fingerprint(candidate_dns.get(control))
                ]
                candidate["dns_records"] = dns_row or {}
                candidate["wildcard_dns_match"] = bool(fingerprint and fingerprint in control_fingerprints)
                candidate["dns_fingerprint"] = list(fingerprint)
                candidate["dns_control_count"] = len(root_controls)
                candidate["dns_controls_answered"] = len(answered_controls)
                candidate["dns_distinct_from_negative_controls"] = bool(
                    fingerprint
                    and len(root_controls) == 3
                    and not answered_controls
                    and completed.returncode == 0
                )
                candidate["state"] = "awaiting_http_fingerprint" if fingerprint else "not_resolved"
                if fingerprint and host in candidate_hosts_dns_reserved:
                    resolved_candidates.append(host)
            candidate_hosts_for_http = resolved_candidates
            candidate_budget_result["dnsx_state"] = "complete" if completed.returncode == 0 else "partial"
            candidate_budget_result["resolved_candidates"] = len(resolved_candidates)
            candidate_budget_result["wildcard_dns_controls_answered"] = sum(
                candidate_dns.get(host) is not None for host in wildcard_control_hosts
            )
            if candidate_inventory_path:
                candidate_inventory_path.write_text(
                    "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in subdomain_candidates),
                    encoding="utf-8",
                )
        elif step.name == "httpx":
            all_http_rows = parse_httpx_jsonl(_read_lines(recon_dir / "http.jsonl"))
            control_rows_by_host: dict[str, dict[str, tuple[Any, ...]]] = {}
            for row in all_http_rows:
                if row["host"] not in set(wildcard_control_hosts):
                    continue
                fingerprint = _http_fingerprint(row, row["host"])
                if fingerprint is not None:
                    control_rows_by_host.setdefault(row["host"], {}).setdefault(str(fingerprint[0]), fingerprint)
            control_fingerprints_by_root: dict[str, dict[str, list[tuple[Any, ...]]]] = {}
            for root in dict.fromkeys(row["root"] for row in subdomain_candidates):
                root_controls = {host for host in wildcard_control_hosts if host.endswith(f".{root}")}
                by_scheme: dict[str, list[tuple[Any, ...]]] = {}
                for control_host in root_controls:
                    for scheme, fingerprint in control_rows_by_host.get(control_host, {}).items():
                        by_scheme.setdefault(scheme, []).append(fingerprint)
                control_fingerprints_by_root[root] = by_scheme
            candidate_rows_by_host: dict[str, dict[str, tuple[Any, ...]]] = {}
            for row in all_http_rows:
                if row["host"] not in set(candidate_hosts_for_http):
                    continue
                fingerprint = _http_fingerprint(row, row["host"])
                if fingerprint is not None:
                    candidate_rows_by_host.setdefault(row["host"], {}).setdefault(str(fingerprint[0]), fingerprint)
            candidate_http_rows = [
                row for row in all_http_rows if row["host"] in set(candidate_hosts_for_http)
            ]
            for candidate in subdomain_candidates:
                host = str(candidate["host"])
                if host not in candidate_hosts_dns_reserved:
                    continue
                fingerprints = candidate_rows_by_host.get(host, {})
                stable_controls_by_scheme: dict[str, tuple[tuple[Any, ...], int] | None] = {}
                for scheme, controls in control_fingerprints_by_root.get(str(candidate["root"]), {}).items():
                    counts: dict[tuple[Any, ...], int] = {}
                    for control_fingerprint in controls:
                        counts[control_fingerprint] = counts.get(control_fingerprint, 0) + 1
                    stable = max(counts, key=counts.get) if counts else None
                    stable_controls_by_scheme[scheme] = (stable, counts.get(stable, 0)) if stable else None
                matching_wildcard = False
                distinct_http = False
                stable_control_count = 0
                for scheme, fingerprint in fingerprints.items():
                    baseline = stable_controls_by_scheme.get(scheme)
                    if not baseline:
                        continue
                    stable_fingerprint, count = baseline
                    stable_control_count = max(stable_control_count, count)
                    if count >= 2 and fingerprint == stable_fingerprint:
                        matching_wildcard = True
                    elif count >= 2:
                        distinct_http = True
                candidate["http_fingerprints"] = [list(fingerprint) for fingerprint in fingerprints.values()]
                candidate["http_fingerprint"] = next(
                    (list(fingerprint) for fingerprint in fingerprints.values()), None
                )
                candidate["tls_fingerprint"] = next(
                    (fingerprint[-1] for fingerprint in fingerprints.values() if fingerprint[-1]), ""
                )
                candidate["wildcard_http_match"] = matching_wildcard
                dns_distinct = bool(candidate.get("dns_distinct_from_negative_controls"))
                distinct = bool(fingerprints and (distinct_http or dns_distinct))
                if distinct and scope_state(effective_policy, host) == "attackable":
                    candidate["state"] = "distinct_service"
                    candidate_hosts_promoted.add(host)
                    if host not in active_hosts:
                        active_hosts.append(host)
                    result.targets.append(
                        {
                            "value": host,
                            "state": "attackable",
                            "source": "wildcard_candidate_fingerprint",
                            "observations": [
                                {
                                    "kind": "bounded_subdomain_candidate",
                                    "root": candidate["root"],
                                    "depth": candidate["depth"],
                                    "dns_fingerprint": candidate.get("dns_fingerprint") or [],
                                    "http_fingerprint": candidate.get("http_fingerprint"),
                                    "tls_fingerprint": candidate.get("tls_fingerprint") or None,
                                }
                            ],
                        }
                    )
                else:
                    if candidate.get("state") == "not_resolved":
                        candidate["reason"] = "DNS lookup returned no candidate record."
                    else:
                        candidate["state"] = "wildcard_or_ambiguous"
                        candidate["reason"] = (
                            "response matches the stable random-label wildcard baseline"
                            if matching_wildcard and not distinct_http
                            else "HTTP fingerprint did not distinguish this host from wildcard controls"
                            if fingerprints and stable_control_count >= 2
                            else "no HTTP response was recorded for this resolved candidate"
                            if not fingerprints
                            else "DNS control responses were inconclusive; a stable HTTP baseline was unavailable"
                            if not dns_distinct
                            else "Candidate response did not differ from the stable wildcard baseline"
                        )
                    result.targets.append(
                        {
                            "value": host,
                            "state": "candidate",
                            "source": "wildcard_candidate",
                            "observations": [
                                {
                                    "kind": "bounded_subdomain_candidate",
                                    "root": candidate["root"],
                                    "depth": candidate["depth"],
                                    "candidate_state": candidate["state"],
                                    "reason": candidate["reason"],
                                }
                            ],
                        }
                    )
            candidate_budget_result["httpx_state"] = "complete" if completed.returncode == 0 else "partial"
            candidate_budget_result["distinct_services"] = len(candidate_hosts_promoted)
            candidate_budget_result["wildcard_or_ambiguous"] = sum(
                row.get("state") == "wildcard_or_ambiguous" for row in subdomain_candidates
            )
            candidate_budget_result["not_resolved"] = sum(
                row.get("state") == "not_resolved" for row in subdomain_candidates
            )
            candidate_budget_result["random_label_http_baseline_count"] = len(
                {host for host in wildcard_control_hosts if control_rows_by_host.get(host)}
            )
            candidate_inventory_path.write_text(
                "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in subdomain_candidates),
                encoding="utf-8",
            )
            partial_http_rows = [row for row in all_http_rows if row["host"] in set(active_hosts)]
            for row in partial_http_rows:
                host = normalize_host(row.get("host") or host_from_url(str(row.get("url") or "")))
                if host and host in active_hosts and not any(item.get("value") == host for item in result.targets):
                    result.targets.append({"value": host, "state": "attackable", "source": "http_probe"})
            partial_route_rows.extend({**row, "source": "http_probe"} for row in partial_http_rows)
            emit_surface("live_service_mapping", partial_route_rows)
            progress(
                "live_service_mapping",
                {
                    "state": "complete"
                    if partial_http_rows
                    else "no_observations"
                    if completed.returncode == 0
                    else "failed",
                    "hosts": len({str(row.get("host") or "") for row in partial_http_rows if row.get("host")}),
                    "routes": len(partial_http_rows),
                },
            )
        elif step.name == "katana":
            partial_crawl_rows = parse_katana_jsonl(_iter_lines(recon_dir / "crawl.jsonl"))
            partial_route_rows.extend(partial_crawl_rows)
            emit_surface("route_crawl", partial_route_rows)
            progress(
                "route_crawl",
                {
                    "state": "complete"
                    if partial_crawl_rows
                    else "no_observations"
                    if completed.returncode == 0
                    else "failed",
                    "hosts": len({host_from_url(str(row.get("url") or "")) for row in partial_crawl_rows}),
                    "routes": len(partial_crawl_rows),
                },
            )

    if wildcard_roots and candidate_budget_result.get("state") == "not_started":
        subdomain_candidates = generate_subdomain_candidates(
            wildcard_roots,
            active_hosts,
            limit=subdomain_candidate_limit,
            extra_labels=subdomain_wordlist,
        )
        missing_dnsx = any(item.get("tool") == "dnsx" for item in skipped)
        candidate_budget_result = {
            "state": "not_run",
            "generated": len(subdomain_candidates),
            "wordlist_labels": len(subdomain_wordlist),
            "dns_reserved": 0,
            "reason": "dnsx is unavailable; candidate names are retained without active DNS or HTTP requests."
            if missing_dnsx
            else "No DNS candidate phase completed; candidate names are retained without promotion.",
        }
        for row in subdomain_candidates:
            row["state"] = "not_checked_tool_unavailable"
            row["reason"] = candidate_budget_result["reason"]

    if wildcard_roots:
        passive_source_names = ("subfinder", "gau")
        missing_sources = [name for name in passive_source_names if name in skipped_tools]
        configured_sources = [name for name in ("subfinder", "gau") if name not in skipped_tools]
        source_outcomes = [tool_outcomes.get(name) for name in configured_sources]
        completed_sources = [
            outcome
            for outcome in source_outcomes
            if outcome and outcome.get("exit_code") == 0 and outcome.get("state") in {"complete", "no_observations"}
        ]
        all_sources_completed = (
            bool(configured_sources) and not missing_sources and len(completed_sources) == len(configured_sources)
        )
        if discovered_in_scope and all_sources_completed:
            subdomain_state = "complete"
            subfinder_reason = None
        elif discovered_in_scope:
            subdomain_state = "partial"
            subfinder_reason = "usable wildcard hosts were found, but one or more passive sources did not complete"
        elif all_sources_completed:
            subdomain_state = "incomplete"
            subfinder_reason = "passive sources completed but returned no usable in-scope hosts"
        elif configured_sources:
            subdomain_state = "incomplete"
            failed_source = next(
                (
                    f"{name}: {outcome.get('reason') or 'failed'}"
                    for name, outcome in zip(configured_sources, source_outcomes, strict=False)
                    if not outcome or outcome.get("exit_code") != 0
                ),
                None,
            )
            subfinder_reason = (
                "; ".join(
                    [
                        *(f"{name} is not installed" for name in missing_sources),
                        *([failed_source] if failed_source else []),
                    ]
                )
                or "one or more passive sources did not complete"
            )
        else:
            subdomain_state = "failed"
            subfinder_reason = "; ".join(f"{name} is not installed" for name in missing_sources)
            if not subfinder_reason:
                subfinder_reason = "no passive wildcard source completed"
        progress(
            "subdomain_enumeration",
            {
                "state": subdomain_state,
                "roots": len(wildcard_roots),
                "discovered_in_scope": discovered_in_scope,
                "excluded_by_scope": excluded_discovered,
                "candidate_discovery": {
                    **candidate_budget_result,
                    "distinct_services": len(candidate_hosts_promoted),
                },
                "sources": {name: tool_outcomes.get(name) for name in ("subfinder", "gau") if name in tool_outcomes},
                **({"reason": subfinder_reason} if subfinder_reason else {}),
            },
        )
    else:
        subdomain_state = "not_applicable"
        subfinder_reason = None

    http_rows = parse_httpx_jsonl(_read_lines(recon_dir / "http.jsonl"))
    allowed_hosts = set(active_hosts)
    http_rows = [
        row
        for row in http_rows
        if row["host"] in allowed_hosts
        and decide(effective_policy, url=row["url"], method="GET").allowed
        and decide(effective_policy, url=row["url"], method="GET").state == "attackable"
    ]
    httpx_outcome = tool_outcomes.get("httpx")
    if httpx_outcome and httpx_outcome.get("state") == "complete" and not http_rows:
        httpx_outcome["state"] = "no_observations"
        httpx_outcome["reason"] = "HTTPx exited successfully but recorded no in-scope HTTP responses."
    for row in http_rows:
        if not row["host"]:
            continue
        existing = next((item for item in result.targets if item.get("value") == row["host"]), None)
        if existing is None:
            result.targets.append({"value": row["host"], "state": "attackable", "source": "http_probe"})
            existing = result.targets[-1]
        if row.get("tech"):
            existing["tech"] = list(dict.fromkeys([*(existing.get("tech") or []), *row["tech"]]))

    crawl_rows = parse_katana_jsonl(_iter_lines(recon_dir / "crawl.jsonl"))
    page_profiles: list[dict[str, Any]] = []
    crawl_diagnostics: list[dict[str, Any]] = []
    javascript_assets: list[dict[str, Any]] = []

    def checkpoint_javascript_asset(asset: dict[str, Any]) -> None:
        inventory_assets = [row for row in javascript_assets if isinstance(row, dict)]
        scripts = sum(row.get("asset_kind") in {"javascript", "worker"} for row in inventory_assets)
        source_maps = sum(bool(row.get("is_source_map")) for row in inventory_assets)
        manifests = sum(row.get("asset_kind") == "web_manifest" for row in inventory_assets)
        route_references = len(
            {
                (str(route.get("method") or "GET"), str(route.get("url") or ""))
                for row in inventory_assets
                for route in row.get("api_references") or []
                if isinstance(route, dict)
            }
        )
        progress(
            "javascript_analysis",
            {
                "state": "running",
                "scripts": scripts,
                "source_maps": source_maps,
                "manifests": manifests,
                "route_references": route_references,
                "external_origins": len(
                    {origin for row in inventory_assets for origin in row.get("external_origins") or []}
                ),
                "javascript_asset": asset,
            },
        )

    katana_hosts = {
        host_from_url(str(row.get("url") or ""))
        for row in crawl_rows
        if host_from_url(str(row.get("url") or "")) in set(active_hosts)
        and not _is_static_asset(str(row.get("url") or ""))
        and _in_scope_url(str(row.get("url") or ""), effective_policy, set(active_hosts))
    }
    # Use Katana for a shallow map; the scoped fallback samples route families
    # and records pages it deferred for later evidence-backed investigation.
    fallback_hosts = set(active_hosts)
    fallback_start_urls = [url for url in start_urls if host_from_url(url) in fallback_hosts]
    for host in sorted(fallback_hosts):
        if not any(host_from_url(url) == host for url in fallback_start_urls):
            fallback_start_urls.append(f"https://{host}/")
    fallback_rows = (
        _crawl_start_urls(
            start_urls=fallback_start_urls,
            hosts=sorted(fallback_hosts),
            policy=effective_policy,
            env=env,
            profile_rows=page_profiles,
            crawl_diagnostics=crawl_diagnostics,
            javascript_assets=javascript_assets,
            javascript_asset_callback=checkpoint_javascript_asset,
            surface_callback=lambda stage, rows: emit_surface(stage, rows),
            follow_discovered_pages=True,
            fetch_script_assets=True,
            cancel_check=cancel_check,
        )
        if fallback_hosts
        else []
    )
    partial_route_rows.extend(fallback_rows)
    emit_surface("fallback_crawl", partial_route_rows)
    script_hosts = set(fallback_hosts)
    script_rows: list[dict[str, Any]] = []
    crawler_profile = {
        "state": "partial"
        if crawl_diagnostics
        else "complete"
        if crawl_rows or fallback_rows or script_rows
        else "no_observations",
        "katana_hosts": len(katana_hosts),
        "fallback_hosts": len(fallback_hosts),
        "fallback_routes": len(fallback_rows),
        "script_analysis_hosts": len(script_hosts),
        "fallback_followed_discovered_pages": True,
        "fallback_reason": "bounded in-scope fallback samples discovered route families",
        "max_recon_pages": effective_policy.get("max_recon_pages") or 250,
        "response_stream_chunk_bytes": CRAWL_READ_CHUNK_BYTES,
        "response_body_limit_bytes": None,
        "request_timeout_seconds": CRAWL_TIMEOUT_SECONDS,
        "diagnostics": crawl_diagnostics,
    }
    javascript_routes = [
        row
        for row in [*fallback_rows, *script_rows]
        if "javascript" in {value.strip() for value in str(row.get("source") or "").split(",")}
    ]
    analyzed_assets = [
        row for row in javascript_assets if row.get("asset_kind") in {"javascript", "worker", "web_manifest"}
    ]
    javascript_failures = [row for row in analyzed_assets if row.get("state") != "complete"]
    javascript_state = "partial" if javascript_failures else "complete" if analyzed_assets else "not_applicable"
    progress(
        "route_crawl",
        {
            "state": "partial"
            if crawl_diagnostics
            else "complete"
            if crawl_rows
            else "no_observations"
            if not wildcard_roots
            else "partial",
            "routes": len(crawl_rows),
            "hosts": len(katana_hosts),
            "hosts_expected": len(active_hosts),
            "reason": "Katana had no scoped route output; fallback crawl is being used" if not crawl_rows else None,
        },
    )
    progress(
        "fallback_crawl",
        {
            "state": crawler_profile["state"],
            "routes": len(fallback_rows),
            "hosts": len(fallback_hosts),
            "scripts": sum(row.get("asset_kind") in {"javascript", "worker"} for row in javascript_assets),
            "manifests": sum(row.get("asset_kind") == "web_manifest" for row in javascript_assets),
            "script_hosts": len(script_hosts),
            "diagnostics": len(crawl_diagnostics),
        },
    )
    progress(
        "javascript_analysis",
        {
            "state": javascript_state,
            "scripts": sum(row.get("asset_kind") in {"javascript", "worker"} for row in javascript_assets),
            "source_maps": sum(
                1 for row in javascript_assets if row.get("is_source_map") and row.get("state") == "complete"
            ),
            "manifests": sum(row.get("asset_kind") == "web_manifest" for row in javascript_assets),
            "route_references": len(
                {
                    (str(route.get("method") or "GET"), str(route.get("url") or ""))
                    for row in javascript_assets
                    for route in row.get("api_references") or []
                    if isinstance(route, dict)
                }
            ),
            "external_origins": len(
                {origin for row in javascript_assets for origin in row.get("external_origins") or []}
            ),
            "routes": len(javascript_routes),
            "failures": len(javascript_failures),
        },
    )
    for row in http_rows:
        tech = row.get("tech") or []
        if tech:
            page_profiles.append(
                fingerprint_page(
                    url=row["url"],
                    status=row.get("status"),
                    headers={},
                    html="",
                    tech_hints=tech,
                )
            )

    def numeric_status(value: Any) -> int | None:
        try:
            status = int(value)
        except (TypeError, ValueError):
            return None
        return status if 100 <= status < 600 else None

    reachability_responses: set[tuple[str, int]] = set()
    for row in [*http_rows, *crawl_rows]:
        status = numeric_status(row.get("status"))
        url = str(row.get("url") or "")
        if status is not None and url and host_from_url(url) in allowed_hosts:
            reachability_responses.add((url, status))
    for profile in page_profiles:
        status = numeric_status(profile.get("status"))
        url = str(profile.get("url") or "")
        if status is not None and url:
            reachability_responses.add((url, status))
    response_checked_hosts = {
        host_from_url(url) for url, _status in reachability_responses if host_from_url(url) in allowed_hosts
    }
    reachable_hosts = set(response_checked_hosts)
    reachability_state = (
        "complete"
        if active_hosts and set(active_hosts).issubset(reachable_hosts)
        else "partial"
        if reachable_hosts
        else "failed"
    )
    progress(
        "reachability",
        {
            "state": reachability_state,
            "checked_hosts": len(response_checked_hosts),
            "reachable_hosts": len(reachable_hosts),
            "expected_hosts": len(active_hosts),
            "reachable_responses": len(reachability_responses),
        },
    )
    initially_fingerprinted_hosts = {
        host_from_url(str(profile.get("url") or ""))
        for profile in page_profiles
        if host_from_url(str(profile.get("url") or ""))
    }
    initial_fingerprinting_state = (
        "complete"
        if active_hosts and set(active_hosts).issubset(initially_fingerprinted_hosts)
        else "partial"
        if initially_fingerprinted_hosts
        else "failed"
    )
    progress(
        "fingerprinting",
        {
            "state": initial_fingerprinting_state,
            "pages": len(page_profiles),
            "hosts_checked": len(initially_fingerprinted_hosts),
            "hosts_expected": len(active_hosts),
        },
    )
    result.target_profile = merge_profiles(page_profiles)
    certificate_candidates: dict[str, dict[str, Any]] = {}
    for row in http_rows:
        observed_on = str(row.get("host") or "")
        for name in row.get("certificate_names") or []:
            candidate = str(name or "").strip().lower().rstrip(".")
            if not candidate:
                continue
            is_wildcard = candidate.startswith("*.")
            concrete_name = f"pah-certificate-check.{candidate[2:]}" if is_wildcard else candidate
            state = scope_state(effective_policy, concrete_name)
            entry = certificate_candidates.setdefault(
                candidate,
                {
                    "name": candidate,
                    "state": "candidate" if state == "attackable" else "out_of_scope",
                    "scope_state": state,
                    "wildcard": is_wildcard,
                    "observed_on": [],
                },
            )
            if observed_on and observed_on not in entry["observed_on"]:
                entry["observed_on"].append(observed_on)
    if certificate_candidates:
        result.target_profile["certificate_name_candidates"] = sorted(
            certificate_candidates.values(), key=lambda item: (item["state"] != "candidate", item["name"])
        )[:200]
    if wildcard_roots:
        existing_target_values = {str(item.get("value") or "") for item in result.targets}
        known_candidate_hosts = {str(item.get("host") or "") for item in subdomain_candidates}
        for certificate in certificate_candidates.values():
            if not certificate.get("wildcard") or certificate.get("state") != "candidate":
                continue
            root = str(certificate.get("name") or "")[2:]
            if not root:
                continue
            for row in generate_subdomain_candidates(
                [root],
                active_hosts,
                limit=min(8, subdomain_candidate_limit),
                extra_labels=subdomain_wordlist,
            ):
                host = str(row.get("host") or "")
                if (
                    not host
                    or host in existing_target_values
                    or host in known_candidate_hosts
                    or scope_state(effective_policy, host) != "attackable"
                ):
                    continue
                row.update(
                    {
                        "source": "wildcard_certificate_san",
                        "state": "not_checked_certificate_candidate",
                        "reason": "Derived from an in-scope wildcard certificate name; retained as a lead and not probed during this recon pass.",
                    }
                )
                subdomain_candidates.append(row)
                known_candidate_hosts.add(host)
        for candidate in subdomain_candidates:
            host = str(candidate.get("host") or "")
            if not host or host in existing_target_values:
                continue
            if candidate.get("state") == "distinct_service":
                continue
            observations = [
                {
                    "kind": "wildcard_certificate_candidate"
                    if candidate.get("source") == "wildcard_certificate_san"
                    else "bounded_subdomain_candidate",
                    "root": candidate.get("root"),
                    "depth": candidate.get("depth"),
                    "candidate_state": candidate.get("state") or "not_evaluated",
                    "reason": candidate.get("reason") or "candidate was not distinguished from the wildcard baseline",
                    "dns_fingerprint": candidate.get("dns_fingerprint") or [],
                    "tls_fingerprint": candidate.get("tls_fingerprint") or None,
                }
            ]
            result.targets.append(
                {
                    "value": host,
                    "state": "candidate",
                    "source": str(candidate.get("source") or "wildcard_candidate"),
                    "observations": observations,
                }
            )
            existing_target_values.add(host)
        result.target_profile["subdomain_candidate_inventory"] = {
            "version": 2,
            "explicit_wildcard_roots": wildcard_roots,
            "generation_limit": subdomain_candidate_limit,
            "wordlist": subdomain_wordlist_metadata,
            "budget": candidate_budget_result,
            "candidate_count": len(subdomain_candidates),
            "wildcard_candidate_count": sum(
                row.get("source") != "wildcard_certificate_san" for row in subdomain_candidates
            ),
            "certificate_san_candidate_count": sum(
                row.get("source") == "wildcard_certificate_san" for row in subdomain_candidates
            ),
            "dns_reserved_names": len(candidate_hosts_dns_reserved) + len(wildcard_control_hosts),
            "http_probed_candidates": len({str(row.get("host") or "") for row in candidate_http_rows if row.get("host")}),
            "distinct_services": len(candidate_hosts_promoted),
            "candidate_artifact": "recon/subdomain-candidate-results.jsonl",
        }
        result.target_profile["subdomain_candidates"] = [
            {
                "host": row.get("host"),
                "root": row.get("root"),
                "depth": row.get("depth"),
                "source": row.get("source"),
                "state": row.get("state"),
                "reason": row.get("reason"),
                "dns_fingerprint": row.get("dns_fingerprint") or [],
                "http_fingerprint": row.get("http_fingerprint"),
                "tls_fingerprint": row.get("tls_fingerprint") or None,
            }
            for row in subdomain_candidates[:100]
        ]
        candidate_inventory_path.write_text(
            "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in subdomain_candidates),
            encoding="utf-8",
        )
    result.target_profile["crawler"] = crawler_profile
    result.target_profile["javascript_assets"] = javascript_assets
    result.target_profile["javascript_analysis_version"] = JAVASCRIPT_ANALYSIS_VERSION
    inferred_products = product_hypotheses(result.targets)
    result.target_profile["product_hypotheses"] = inferred_products
    fingerprinted_targets = {
        normalize_host(target.get("value"))
        for target in result.targets
        if target.get("tech") and normalize_host(target.get("value"))
    }
    progress(
        "product_mapping",
        {
            "state": "complete" if fingerprinted_targets else "no_observations",
            "hosts": len(result.targets),
            "fingerprinted_hosts": len(fingerprinted_targets),
            "product_hypotheses": len(inferred_products),
            "basis": "per-host technology fingerprints; each proposed shared product remains inferred",
        },
    )
    browser_rows: list[dict[str, Any]] = []
    browser_profiles: list[dict[str, Any]] = []
    browser_auth_results: list[dict[str, Any]] = []
    browser_auth_headers: dict[str, dict[str, str]] = {}
    browser_errors: list[str] = []
    browser_discovery_errors: list[dict[str, Any]] = []
    authentication_state = "not_applicable" if not active_hosts else "not_configured"
    starts_by_host: dict[str, list[str]] = {host: [] for host in active_hosts}
    httpx_hosts: set[str] = set()
    spa_hosts = {
        str(row.get("host") or "")
        for row in http_rows
        if any(SPA_TECH_RE.search(str(tech)) for tech in row.get("tech") or [])
    }
    for url in start_urls:
        host = host_from_url(url)
        if host in starts_by_host and url not in starts_by_host[host]:
            starts_by_host[host].append(url)
    for row in http_rows:
        host = str(row.get("host") or "")
        url = str(row.get("url") or "")
        if host in starts_by_host and url:
            httpx_hosts.add(host)
            if url not in starts_by_host[host]:
                starts_by_host[host].append(url)
    # Browser preflight is for login discovery and SPA bootstrap traffic, not a
    # second general-purpose crawler. The deterministic crawler already owns
    # route enumeration. Probe common login paths only on the explicit app hosts,
    # wildcard roots and service names likely to host an interactive application.
    explicit_hosts = {host_from_url(url) for url in start_urls if host_from_url(url)}
    login_candidate_hosts = set(explicit_hosts)
    if wildcard_roots:
        for root_host in wildcard_roots:
            for candidate in (root_host, f"www.{root_host}", f"app.{root_host}"):
                if candidate in starts_by_host:
                    login_candidate_hosts.add(candidate)
        login_service_labels = {
            "account",
            "accounts",
            "app",
            "auth",
            "console",
            "exchange",
            "futures",
            "id",
            "identity",
            "login",
            "m",
            "member",
            "portal",
            "signin",
            "trade",
            "user",
            "www",
        }
        for host in active_hosts:
            if login_service_labels.intersection(host.split(".")):
                login_candidate_hosts.add(host)
    else:
        # Exact-domain and web-app scans explicitly authorize their supplied
        # host set, so try the login routes on those hosts.
        login_candidate_hosts.update(active_hosts)
    browser_candidate_hosts = set(explicit_hosts) | set(login_candidate_hosts) | spa_hosts

    # A login URL configured with a reusable identity is a stronger signal than
    # guessing routes. Keep it same-scope and associate its host with the profile.
    configured_login_urls: set[str] = set()
    for profile in auth_profiles or []:
        credentials = profile.get("credentials") if isinstance(profile, dict) else None
        login_url = str(credentials.get("login_url") or "").strip() if isinstance(credentials, dict) else ""
        signup_url = str(credentials.get("signup_url") or "").strip() if isinstance(credentials, dict) else ""
        login_host = host_from_url(login_url)
        if login_host in starts_by_host and decide(effective_policy, url=login_url, method="GET").allowed:
            login_candidate_hosts.add(login_host)
            browser_candidate_hosts.add(login_host)
            configured_login_urls.add(login_url)
            if login_url not in starts_by_host[login_host]:
                starts_by_host[login_host].append(login_url)
        signup_host = host_from_url(signup_url)
        if signup_host in starts_by_host and decide(effective_policy, url=signup_url, method="GET").allowed:
            login_candidate_hosts.add(signup_host)
            browser_candidate_hosts.add(signup_host)

    # Use routes found by the deterministic crawler as login candidates.
    for row in [*crawl_rows, *fallback_rows, *historical_rows]:
        url = str(row.get("url") or row.get("input") or "")
        host = host_from_url(url)
        method = str(row.get("method") or "GET").upper()
        if host in starts_by_host and method in {"GET", "HEAD"} and AUTH_URL_RE.search(url):
            login_candidate_hosts.add(host)
            browser_candidate_hosts.add(host)
            if url not in starts_by_host[host]:
                starts_by_host[host].append(url)
    for host in sorted(browser_candidate_hosts):
        if host not in httpx_hosts:
            url = f"https://{host}/"
            if url not in starts_by_host[host]:
                starts_by_host[host].append(url)
        scheme = "https" if any(url.startswith("https://") for url in starts_by_host[host]) else "http"
        if host in login_candidate_hosts:
            for path in ("/login", "/signin", "/sign-in", "/auth/login", "/account/login", "/user/login"):
                login_url = f"{scheme}://{host}{path}"
                if (
                    decide(effective_policy, url=login_url, method="GET").allowed
                    and login_url not in starts_by_host[host]
                ):
                    starts_by_host[host].append(login_url)
    browser_start_urls: list[str] = []
    for host in sorted(browser_candidate_hosts):
        host_urls = starts_by_host[host]
        # General routes have already been enumerated and queued from Katana.
        # Reopening every route in Chromium made login preflight dominate the
        # campaign. Bootstrap each host once, then visit only observed or
        # operator-configured authentication URLs; the browser follows further
        # auth links itself while the campaign tests every discovered route.
        root_urls = [url for url in host_urls if urlsplit(url).path in {"", "/"} and not urlsplit(url).query]
        auth_urls = [url for url in host_urls if url in configured_login_urls or AUTH_URL_RE.search(url)]
        selected = list(dict.fromkeys([*(root_urls[:1]), *auth_urls]))
        if not selected and host_urls:
            selected = host_urls[:1]
        browser_start_urls.extend(selected)
    browser_batches = (
        [(sorted(browser_candidate_hosts), browser_start_urls, sorted(login_candidate_hosts & browser_candidate_hosts))]
        if browser_candidate_hosts
        else []
    )
    browser_checked_hosts: set[str] = set()
    browser_reachable_hosts: set[str] = set()
    browser_discovery_state = "failed" if browser_candidate_hosts else "not_applicable"
    if browser_batches:
        progress(
            "login_discovery",
            {
                "state": "running",
                "start_urls": len(browser_start_urls),
                "auth_candidate_hosts": len(login_candidate_hosts & browser_candidate_hosts),
                "browser_hosts": len(browser_candidate_hosts),
                "batches_total": len(browser_batches),
            },
        )
        for batch_index, (batch_hosts, batch_urls, batch_auth_hosts) in enumerate(browser_batches, start=1):
            try:
                browser = discover_in_browser(
                    start_urls=batch_urls,
                    hosts=batch_hosts,
                    auth_hosts=batch_auth_hosts,
                    policy=effective_policy,
                    profiles=auth_profiles or [],
                    proxy_url=(env or {}).get("HTTPS_PROXY") or (env or {}).get("https_proxy"),
                    data_dir=data_dir,
                    scan_id=scan_id,
                    allow_auth_origin=allow_auth_origin,
                    action_decider=action_decider,
                    cancel_check=cancel_check,
                    target_headers_by_host=target_headers_by_host,
                )
            except CyberSafetyBlocked as exc:
                # A model-policy block during browser login is an authentication
                # coverage gap, not a reason to abandon deterministic recon or
                # the unauthenticated campaign. Keep the exact host batch and
                # error class visible, but never forward provider internals.
                message = str(
                    getattr(exc, "public_message", None) or "Cyber safety policy blocked the login controller."
                )
                browser_errors.append(f"browser login controller blocked by provider policy ({batch_index})")
                browser_discovery_errors.append(
                    {
                        "batch": batch_index,
                        "hosts": list(batch_hosts),
                        "code": "cyber_safety_blocked",
                        "message": message[:500],
                    }
                )
                browser_profiles.append(
                    {"pages_checked": [], "coverage_gaps": ["login_controller:cyber_safety_blocked"]}
                )
                for profile in auth_profiles or []:
                    browser_auth_results.append(
                        {
                            "label": str(profile.get("label") or ""),
                            "role": profile.get("role"),
                            "status": "provider_policy_blocked",
                            "error_code": "cyber_safety_blocked",
                            "hosts": list(batch_hosts),
                            "authenticated_hosts": [],
                        }
                    )
                browser_discovery_state = "partial" if browser_checked_hosts else "failed"
                progress(
                    "login_discovery",
                    {
                        "state": browser_discovery_state,
                        "batch": batch_index,
                        "batches_total": len(browser_batches),
                        "hosts_checked": len(browser_checked_hosts),
                        "reason": "provider_policy_blocked; unauthenticated work continues",
                    },
                )
                continue
            except Exception as exc:
                error_code = re.sub(r"[^A-Za-z0-9_.-]", "_", str(getattr(exc, "code", type(exc).__name__)))[:96]
                public_message = str(getattr(exc, "public_message", None) or type(exc).__name__)[:500]
                browser_errors.append(f"browser login controller unavailable ({error_code})")
                browser_discovery_errors.append(
                    {
                        "batch": batch_index,
                        "hosts": list(batch_hosts),
                        "code": error_code,
                        "message": public_message,
                    }
                )
                browser_profiles.append({"pages_checked": [], "coverage_gaps": [f"login_controller:{error_code}"]})
                for profile in auth_profiles or []:
                    browser_auth_results.append(
                        {
                            "label": str(profile.get("label") or ""),
                            "role": profile.get("role"),
                            "status": "browser_controller_unavailable",
                            "error_code": error_code,
                            "hosts": list(batch_hosts),
                            "authenticated_hosts": [],
                        }
                    )
                browser_discovery_state = "partial" if browser_checked_hosts else "failed"
                progress(
                    "login_discovery",
                    {
                        "state": browser_discovery_state,
                        "batch": batch_index,
                        "batches_total": len(browser_batches),
                        "hosts_checked": len(browser_checked_hosts),
                        "reason": f"browser_controller_unavailable:{error_code}; unauthenticated work continues",
                    },
                )
                continue
            browser_profiles.append(browser.get("target_profile") or {})
            for row in browser.get("endpoints") or []:
                labels = row.get("auth_profiles")
                if not isinstance(labels, list):
                    labels = [str(row.get("auth_profile") or "none")]
                browser_rows.append({**row, "auth_profiles": list(dict.fromkeys(str(label) for label in labels))})
            browser_errors.extend(browser.get("errors") or [])
            browser_auth_headers.update(browser.get("auth_headers") or {})
            for auth_result in browser.get("auth_results") or []:
                browser_auth_results.append(
                    {**auth_result, "batch": batch_index, "hosts": auth_result.get("hosts") or batch_hosts}
                )
            batch_profile = browser.get("target_profile") or {}
            for page in batch_profile.get("pages_checked") or []:
                page_host = host_from_url(str(page.get("url") or ""))
                if page_host in batch_hosts and numeric_status(page.get("status")) is not None:
                    browser_checked_hosts.add(page_host)
                    browser_reachable_hosts.add(page_host)
            browser_discovery_state = (
                "complete"
                if batch_hosts and set(batch_hosts).issubset(browser_checked_hosts)
                else "partial"
                if browser_checked_hosts
                else "failed"
            )
            progress(
                "login_discovery",
                {
                    "state": browser_discovery_state,
                    "batches_total": len(browser_batches),
                    "batches_completed": batch_index,
                    "hosts_checked": len(browser_checked_hosts),
                    "routes_discovered": len(browser_rows),
                },
            )
        result.auth_headers = browser_auth_headers
        result.errors.extend(browser_errors)

        technologies = {
            str(item.get("name")): dict(item)
            for item in result.target_profile.get("technologies", [])
            if item.get("name")
        }
        auth_flows = [*result.target_profile.get("auth_flows", [])]
        workflow_hints = list(result.target_profile.get("workflow_hints") or [])
        workflow_transitions: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}

        def keep_transition(item: Any) -> None:
            if not isinstance(item, dict):
                return
            key = (
                str(item.get("from_url") or ""),
                str(item.get("to_url") or ""),
                str(item.get("method") or "GET"),
                str(item.get("kind") or ""),
                str(item.get("auth_profile") or "none"),
            )
            workflow_transitions.setdefault(key, item)

        for transition in result.target_profile.get("workflow_transitions") or []:
            keep_transition(transition)
        pages = [*(result.target_profile.get("pages_checked") or [])]
        coverage_gaps = list(result.target_profile.get("coverage_gaps") or [])
        auth_origins: set[str] = set()
        for browser_profile in browser_profiles:
            for item in browser_profile.get("technologies") or []:
                name = str(item.get("name") or "")
                if not name:
                    continue
                current = technologies.setdefault(name, dict(item))
                current["confidence"] = max(float(current.get("confidence") or 0), float(item.get("confidence") or 0))
                evidence = current.setdefault("evidence", [])
                for entry in item.get("evidence") or []:
                    if entry not in evidence:
                        evidence.append(entry)
            auth_flows.extend(browser_profile.get("auth_flows") or [])
            workflow_hints.extend(browser_profile.get("workflow_hints") or [])
            for transition in browser_profile.get("workflow_transitions") or []:
                keep_transition(transition)
            pages.extend(browser_profile.get("pages_checked") or [])
            coverage_gaps.extend(browser_profile.get("coverage_gaps") or [])
            auth_origins.update(str(origin) for origin in browser_profile.get("auth_origins") or [])
        missing_browser_hosts = sorted(browser_candidate_hosts - browser_checked_hosts)
        if missing_browser_hosts:
            coverage_gaps.append(f"browser_hosts_unvisited:{len(missing_browser_hosts)}")
        browser_profile = {
            "technologies": sorted(technologies.values(), key=lambda item: (-item["confidence"], item["name"])),
            "auth_flows": list({(str(flow.get("type")), str(flow.get("url"))): flow for flow in auth_flows}.values()),
            "workflow_hints": list(dict.fromkeys(workflow_hints)),
            "workflow_transitions": list(workflow_transitions.values()),
            "pages_checked": list({(str(page.get("url")), page.get("status")): page for page in pages}.values()),
            "auth_results": browser_auth_results,
            "auth_origins": sorted(auth_origins),
            "coverage_gaps": list(dict.fromkeys(coverage_gaps)),
            "browser_discovery_errors": browser_discovery_errors,
        }
        browser_profile["login_detected"] = bool(browser_profile["auth_flows"])
        result.target_profile.update(browser_profile)
        partial_route_rows.extend(browser_rows)
        emit_surface("browser_observation", partial_route_rows)
        if result.target_profile.get("login_detected") and not auth_profiles:
            result.target_profile["coverage_gaps"] = list(
                dict.fromkeys(
                    [*(result.target_profile.get("coverage_gaps") or []), "authentication_profiles_not_configured"]
                )
            )
        pages_mapped = len(result.target_profile.get("pages_checked") or [])
        discovery_complete = not missing_browser_hosts and all(
            profile.get("pages_checked") for profile in browser_profiles
        )
        progress(
            "login_discovery",
            {
                "state": "complete" if discovery_complete else "partial" if pages_mapped else "failed",
                "pages": pages_mapped,
                "hosts_checked": len(browser_checked_hosts),
                "hosts_expected": len(browser_candidate_hosts),
                "batches_completed": len(browser_batches),
                "batches_total": len(browser_batches),
                "flows": len(result.target_profile.get("auth_flows") or []),
            },
        )
        attempted = browser_profile.get("auth_results") or []
        configured = sum(1 for item in auth_profiles or [] if item.get("status") == "ready")
        if not auth_profiles:
            authentication_state = "required" if result.target_profile.get("login_detected") else "not_configured"
        elif attempted and all(row.get("status") == "authenticated" for row in attempted):
            authentication_state = "complete"
        else:
            authentication_state = "partial"
        progress(
            "authentication",
            {
                "state": authentication_state,
                "profiles_attempted": len(attempted),
                "profiles_configured": len(auth_profiles or []),
                "profiles_ready": configured,
            },
        )
    else:
        result.target_profile.setdefault("auth_flows", [])
        result.target_profile.setdefault("pages_checked", [])
        result.target_profile.setdefault("auth_results", [])
        result.target_profile.setdefault("coverage_gaps", [])
        progress(
            "login_discovery",
            {"state": "not_applicable", "reason": "no browser-dependent host or route was identified"},
        )
    target_seed_rows = [
        {"url": url, "method": "GET", "source": "target"}
        for url in start_urls
        if _in_scope_url(url, effective_policy, allowed_hosts, "GET")
    ]
    candidate_endpoints = (
        endpoints_from_urls(target_seed_rows, source="target")
        + endpoints_from_urls(http_rows, source="recon")
        + endpoints_from_urls(crawl_rows, source="crawl")
        + endpoints_from_urls(fallback_rows, source="crawl")
        + endpoints_from_urls(script_rows, source="javascript")
        + browser_rows
        + endpoints_from_urls(historical_rows, source="historical_archive")
        + endpoints_from_urls(spec.get("context_endpoints") or [], source="context")
    )
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for endpoint in candidate_endpoints:
        endpoint["host"] = host_from_url(str(endpoint.get("url") or ""))
        key = (endpoint["method"], endpoint["url"])
        if key in by_key:
            current_sources = {
                source.strip() for source in str(by_key[key].get("source") or "recon").split(",") if source.strip()
            }
            incoming_source = str(endpoint.get("source") or "recon").strip()
            if incoming_source:
                current_sources.update(source.strip() for source in incoming_source.split(",") if source.strip())
            by_key[key]["source"] = ",".join(sorted(current_sources))
            current_profiles = by_key[key].setdefault("auth_profiles", [])
            for label in endpoint.get("auth_profiles") or []:
                if label not in current_profiles:
                    current_profiles.append(label)
            current_params = by_key[key].setdefault("params", [])
            for parameter in endpoint.get("params") or []:
                if parameter not in current_params:
                    current_params.append(parameter)
            current_body_params = by_key[key].setdefault("body_params", [])
            for parameter in endpoint.get("body_params") or []:
                if parameter not in current_body_params:
                    current_body_params.append(parameter)
            current_hints = by_key[key].setdefault("workflow_hints", [])
            for hint in endpoint.get("workflow_hints") or []:
                if hint not in current_hints:
                    current_hints.append(hint)
            continue
        if _is_static_asset(endpoint["url"]):
            continue
        decision = decide(effective_policy, url=endpoint["url"], method=endpoint["method"])
        if not decision.allowed or decision.host not in allowed_hosts:
            continue
        by_key[key] = endpoint
    result.endpoints = list(by_key.values())
    result.target_profile["endpoint_count"] = len(result.endpoints)
    statuses = [
        int(page["status"])
        for page in result.target_profile.get("pages_checked") or []
        if isinstance(page.get("status"), int)
    ]
    auth_results = result.target_profile.get("auth_results") or []
    auth_profiles_configured = [profile for profile in (auth_profiles or []) if profile.get("status") == "ready"]
    api_endpoints = [
        endpoint
        for endpoint in result.endpoints
        if re.search(r"/api(?:/|$)|/graphql(?:/|$)|/rest(?:/|$)|/v[0-9]+(?:/|$)", str(endpoint.get("path") or ""), re.I)
    ]
    authenticated_routes = [
        endpoint
        for endpoint in result.endpoints
        if any(label != "none" for label in endpoint.get("auth_profiles") or [])
    ]
    discovery_sources: dict[str, int] = {}
    for endpoint in result.endpoints:
        for source in str(endpoint.get("source") or "recon").split(","):
            value = source.strip() or "recon"
            discovery_sources[value] = discovery_sources.get(value, 0) + 1
    result.target_profile["surface_counts"] = {
        "hosts": len(active_hosts),
        "routes": len(result.endpoints),
        "api_routes": len(api_endpoints),
        "authenticated_routes": len(authenticated_routes),
        "auth_profiles": len(auth_profiles or []),
        "auth_profiles_ready": len(auth_profiles_configured),
        "auth_profiles_invalid": len(auth_profiles or []) - len(auth_profiles_configured),
        "context_routes_imported": len(spec.get("context_endpoints") or []),
        "context_files": len((spec.get("context_inventory") or {}).get("files") or []),
        "context_routes_excluded": int((spec.get("context_inventory") or {}).get("excluded_out_of_scope") or 0),
        "routes_by_discovery_source": discovery_sources,
    }
    reachability_checked_hosts = response_checked_hosts | browser_checked_hosts
    all_reachable_hosts = reachable_hosts | browser_reachable_hosts
    all_reachability_responses = set(reachability_responses)
    for page in result.target_profile.get("pages_checked") or []:
        status = numeric_status(page.get("status"))
        url = str(page.get("url") or "")
        if status is not None and url:
            all_reachability_responses.add((url, status))
    final_reachability_state = (
        "complete"
        if active_hosts and set(active_hosts).issubset(all_reachable_hosts)
        else "partial"
        if all_reachable_hosts
        else "failed"
    )
    if final_reachability_state == "failed":
        recon_gaps = list(result.target_profile.get("coverage_gaps") or [])
        recon_gaps.append("reachability:no_http_response_recorded")
        result.target_profile["coverage_gaps"] = list(dict.fromkeys(recon_gaps))
    elif final_reachability_state == "partial":
        recon_gaps = list(result.target_profile.get("coverage_gaps") or [])
        recon_gaps.append("reachability:partial_host_response_coverage")
        result.target_profile["coverage_gaps"] = list(dict.fromkeys(recon_gaps))
    fingerprinted_hosts = {
        host_from_url(str(page.get("url") or ""))
        for page in result.target_profile.get("pages_checked") or []
        if host_from_url(str(page.get("url") or ""))
    }
    fingerprinting_state = (
        "complete"
        if active_hosts and set(active_hosts).issubset(fingerprinted_hosts)
        else "partial"
        if fingerprinted_hosts
        else "failed"
    )
    endpoint_hosts = {str(endpoint.get("host") or "") for endpoint in result.endpoints if endpoint.get("host")}
    surface_state = (
        "complete"
        if result.endpoints and set(active_hosts).issubset(endpoint_hosts)
        else "partial"
        if result.endpoints
        else "failed"
    )
    result.target_profile["recon"] = {
        "tools": tool_outcomes,
        "skipped_tools": sorted(str(name) for name in skipped_tools if name),
        "wildcard_roots": wildcard_roots,
        "discovered_in_scope_hosts": discovered_in_scope,
        "excluded_discovered_hosts": excluded_discovered,
    }
    recon_gaps = list(result.target_profile.get("coverage_gaps") or [])
    if wildcard_roots and subdomain_state != "complete":
        recon_gaps.append(f"wildcard_enumeration_incomplete:{subfinder_reason or 'unknown'}")
    if crawl_diagnostics:
        recon_gaps.append(f"fallback_crawler_partial:{len(crawl_diagnostics)} request or response events need review")
    result.target_profile["coverage_gaps"] = list(dict.fromkeys(recon_gaps))
    result.target_profile["phase_outcomes"] = {
        "historical_urls": {
            "state": "complete"
            if tool_outcomes.get("gau", {}).get("state") in {"complete", "no_observations"}
            else "partial"
            if historical_rows
            else "failed"
            if tool_outcomes.get("gau", {}).get("state") == "failed"
            else "not_applicable",
            "routes": len(historical_rows),
            "new_hosts": tool_outcomes.get("gau", {}).get("new_hosts", 0),
            "source": "gau",
        },
        "subdomain_enumeration": {
            "state": subdomain_state,
            "roots": len(wildcard_roots),
            "discovered_in_scope": discovered_in_scope,
            "excluded_by_scope": excluded_discovered,
            "sources": {name: tool_outcomes.get(name) for name in ("subfinder", "gau") if name in tool_outcomes},
            **({"reason": subfinder_reason} if subfinder_reason else {}),
        },
        "reachability": {
            "state": final_reachability_state,
            "pages_checked": len(statuses),
            "hosts_checked": len(reachability_checked_hosts),
            "hosts_expected": len(active_hosts),
            "reachable_responses": len(all_reachability_responses),
            "status_codes": sorted({status for _url, status in all_reachability_responses}),
        },
        "fingerprinting": {
            "state": fingerprinting_state,
            "hosts_checked": len(fingerprinted_hosts),
            "hosts_expected": len(active_hosts),
            "technologies": len(result.target_profile.get("technologies") or []),
        },
        "login_discovery": {
            "state": browser_discovery_state,
            "hosts_checked": len(browser_checked_hosts),
            "hosts_expected": len(browser_candidate_hosts),
            "flows": len(result.target_profile.get("auth_flows") or []),
        },
        "authentication": {
            "state": authentication_state,
            "profiles_configured": len(auth_profiles or []),
            "profiles_ready": len(auth_profiles_configured),
            "profiles_attempted": len(auth_results),
        },
        "surface_mapping": {
            "state": "partial" if crawl_diagnostics and surface_state == "complete" else surface_state,
            "routes": len(result.endpoints),
            "api_routes": len(api_endpoints),
            "crawler_events": len(crawl_diagnostics),
        },
        "route_crawl": {
            "state": "partial" if crawl_diagnostics else "complete" if crawl_rows else "no_observations",
            "routes": len(crawl_rows),
            "hosts": len(katana_hosts),
            "hosts_expected": len(active_hosts),
        },
        "fallback_crawl": {
            "state": crawler_profile["state"],
            "routes": len(fallback_rows),
            "hosts": len(fallback_hosts),
            "diagnostics": len(crawl_diagnostics),
        },
        "javascript_analysis": {
            "state": javascript_state,
            "scripts": sum(row.get("asset_kind") in {"javascript", "worker"} for row in javascript_assets),
            "source_maps": sum(
                1 for row in javascript_assets if row.get("is_source_map") and row.get("state") == "complete"
            ),
            "manifests": sum(row.get("asset_kind") == "web_manifest" for row in javascript_assets),
            "route_references": len(
                {
                    (str(route.get("method") or "GET"), str(route.get("url") or ""))
                    for row in javascript_assets
                    for route in row.get("api_references") or []
                    if isinstance(route, dict)
                }
            ),
            "external_origins": len(
                {origin for row in javascript_assets for origin in row.get("external_origins") or []}
            ),
            "routes": len(javascript_routes),
            "failures": len(javascript_failures),
        },
        "product_mapping": {
            "state": "complete" if fingerprinted_targets else "no_observations",
            "hosts": len(result.targets),
            "fingerprinted_hosts": len(fingerprinted_targets),
            "product_hypotheses": len(inferred_products),
            "basis": "per-host technology fingerprints; each proposed shared product remains inferred",
        },
        "api_mapping": {
            "state": "complete" if api_endpoints else "no_observations",
            "routes": len(api_endpoints),
            "sources": sorted(
                {
                    source.strip()
                    for endpoint in api_endpoints
                    for source in str(endpoint.get("source") or "").split(",")
                    if source.strip()
                }
            ),
        },
    }
    gau_outcome = tool_outcomes.get("gau")
    progress(
        "historical_urls",
        {
            "state": "complete"
            if gau_outcome and gau_outcome.get("state") in {"complete", "no_observations"}
            else "partial"
            if historical_rows
            else "failed"
            if gau_outcome and gau_outcome.get("state") == "failed"
            else "not_applicable",
            "routes": len(historical_rows),
        },
    )
    progress(
        "api_mapping",
        {
            "state": "complete" if api_endpoints else "no_observations",
            "routes": len(api_endpoints),
        },
    )
    progress(
        "surface_mapping",
        {
            "state": surface_state,
            "routes": len(result.endpoints),
            "api_routes": len(api_endpoints),
        },
    )
    _write_summary(recon_dir, result)
    return result


def _write_summary(recon_dir: Path, result: ReconResult) -> None:
    payload = result.as_dict()
    payload["targets"] = [target for target in result.targets if target.get("value")]
    (recon_dir / "summary.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="open-kritt deterministic recon")
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--scan-json", required=True, help="scan row as JSON")
    parser.add_argument("--scope-policy", default=None)
    parser.add_argument("--port-scan", action="store_true")
    args = parser.parse_args(argv)
    scan = json.loads(Path(args.scan_json).read_text(encoding="utf-8"))
    policy = load_scope_policy(args.scope_policy) if args.scope_policy else policy_from_scan(scan)
    result = run_recon(
        workspace_dir=args.workspace,
        scan=scan,
        policy=policy,
        port_scan=args.port_scan,
    )
    print(json.dumps(result.as_dict(), indent=2, sort_keys=True))
    return 0 if not result.errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
