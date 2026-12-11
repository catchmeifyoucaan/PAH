"""Scope decisions for live web targets.

The scan's ``scope_policy`` is the single source of truth: a host that is not
listed is blocked, ``visit_only`` hosts are read-only, and ``blocked`` hosts are
never contacted. The egress proxy imports this module so the same rules apply to
plain HTTP, CONNECT tunnels and recon commands. Keep the accepted values in sync
with ``backend/src/lib/webScope.js``.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SCOPE_STATES = ("attackable", "visit_only", "auth_only", "blocked")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DESTRUCTIVE_METHODS = frozenset({"PUT", "PATCH", "DELETE"})

# Control-plane traffic (model providers, package registries, the engine's own
# update checks) must keep working even though it is outside the target scope.
CONTROL_PLANE_HOSTS = frozenset(
    {
        "api.openai.com",
        "auth.openai.com",
        "chatgpt.com",
        "api.anthropic.com",
        "openrouter.ai",
        "api.cursor.sh",
        "cursor.sh",
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "registry.npmjs.org",
        "pypi.org",
        "files.pythonhosted.org",
        "api.interactsh.com",
        "interact.sh",
    }
)


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    state: str
    reason: str
    host: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "state": self.state,
            "reason": self.reason,
            "host": self.host,
        }


def normalize_host(value: Any) -> str:
    """Lowercase a hostname and drop a trailing dot; return '' when empty."""

    raw = str(value or "").strip().lower().rstrip(".")
    if not raw:
        return ""
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if raw.count(":") == 1 and not raw.replace(":", "").isdigit():
        # host:port
        raw = raw.split(":", 1)[0]
    return raw


def host_from_url(url: str) -> str:
    try:
        return normalize_host(urlsplit(url).hostname or "")
    except ValueError:
        return ""


def redact_url_query(url: str) -> str:
    """Keep query parameter names but remove values before URLs reach models/logs."""

    try:
        parts = urlsplit(str(url or ""))
        if not parts.scheme or not parts.netloc:
            return str(url or "").split("#", 1)[0]
        query = urlencode([(key, "") for key, _value in parse_qsl(parts.query, keep_blank_values=True)])
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))
    except ValueError:
        return str(url or "").split("#", 1)[0].split("?", 1)[0]


def is_private_address(address: str) -> bool:
    """True for addresses a scan must never reach without an explicit opt-in."""

    value = str(address or "").strip().strip("[]")
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return True
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return bool(
        parsed.is_private
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
        or parsed.is_reserved
        or parsed.is_unspecified
    )


def policy_from_scan(scan: dict[str, Any] | None) -> dict[str, Any]:
    """Read ``scope_policy`` from a scan row (dict or JSON string)."""

    raw = (scan or {}).get("scope_policy")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raw = None
    return raw if isinstance(raw, dict) else {}


def load_scope_policy(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def scope_hosts(policy: dict[str, Any]) -> list[dict[str, Any]]:
    hosts = policy.get("hosts")
    if not isinstance(hosts, list):
        return []
    return [item for item in hosts if isinstance(item, dict) and normalize_host(item.get("value"))]


def scope_state(policy: dict[str, Any], host: str) -> str:
    value = normalize_host(host)
    if not value:
        return "blocked"
    wildcard_match: str | None = None
    wildcard_length = -1
    for item in scope_hosts(policy):
        candidate = normalize_host(item.get("value"))
        state = str(item.get("state") or "blocked")
        if state not in SCOPE_STATES:
            state = "blocked"
        if candidate == value:
            return state
        if candidate.startswith("*.") and value.endswith(candidate[1:]):
            # More-specific wildcard rules override broader ones; for equal
            # specificity the later policy entry wins, matching exact entries.
            if len(candidate) >= wildcard_length:
                wildcard_match = state
                wildcard_length = len(candidate)
    return wildcard_match or "blocked"


def is_protected_url(policy: dict[str, Any], url: str) -> bool:
    try:
        request = urlsplit(str(url or "").strip())
    except ValueError:
        return True
    if not request.scheme or not request.netloc:
        return False
    for protected in policy.get("protected_urls") or []:
        try:
            prefix = urlsplit(str(protected or "").strip())
        except ValueError:
            continue
        if not prefix.scheme or not prefix.netloc:
            continue
        if (request.scheme.lower(), request.netloc.lower()) != (prefix.scheme.lower(), prefix.netloc.lower()):
            continue
        path = prefix.path.rstrip("/") or "/"
        request_path = request.path or "/"
        if request_path == path or request_path.startswith(path.rstrip("/") + "/"):
            return True
    return False


def is_control_plane_host(host: str) -> bool:
    value = normalize_host(host)
    return value in CONTROL_PLANE_HOSTS


def decide(
    policy: dict[str, Any],
    *,
    url: str = "",
    host: str = "",
    method: str = "GET",
    resolved_addresses: Iterable[str] | None = None,
) -> ScopeDecision:
    """Allow or deny one request.

    ``resolved_addresses`` lets the proxy pass in pinned DNS answers so a
    rebinding hostname cannot swap to a private address after the check.
    """

    resolved_host = normalize_host(host) or host_from_url(url)
    verb = str(method or "GET").upper()
    if is_control_plane_host(resolved_host):
        return ScopeDecision(True, "attackable", "control-plane traffic", resolved_host)
    if not resolved_host:
        return ScopeDecision(False, "blocked", "missing host", resolved_host)

    state = scope_state(policy, resolved_host)
    if state == "blocked":
        return ScopeDecision(False, "blocked", "host is not in scope", resolved_host)

    allowed_methods = policy.get("allowed_methods")
    if isinstance(allowed_methods, list):
        normalized_methods = {str(item).strip().upper() for item in allowed_methods if str(item).strip()}
        if verb not in normalized_methods:
            return ScopeDecision(False, state, "method is not allowed by the active scope policy", resolved_host)

    allow_private = bool(policy.get("allow_private"))
    addresses = list(resolved_addresses or [])
    if addresses and not allow_private:
        private_hits = [address for address in addresses if is_private_address(address)]
        if private_hits:
            return ScopeDecision(
                False,
                state,
                f"resolves to private address: {', '.join(private_hits[:3])}",
                resolved_host,
            )

    if state == "visit_only" and verb not in SAFE_METHODS:
        return ScopeDecision(False, "visit_only", "visit-only host is read-only", resolved_host)

    if state == "auth_only" and verb not in {"GET", "HEAD", "OPTIONS", "POST"}:
        return ScopeDecision(False, "auth_only", "authentication-only host blocks this method", resolved_host)

    if verb in DESTRUCTIVE_METHODS and not bool(policy.get("allow_destructive")):
        return ScopeDecision(False, state, "destructive methods are disabled in standard mode", resolved_host)

    if url and is_protected_url(policy, url):
        return ScopeDecision(False, state, "URL is auth-only/protected", resolved_host)

    reason = "authentication-only request" if state == "auth_only" else "in scope"
    return ScopeDecision(True, state, reason, resolved_host)


def payload_addresses(payload: dict[str, Any]) -> list[str]:
    addresses = payload.get("addresses")
    if isinstance(addresses, list):
        return [str(item) for item in addresses if str(item).strip()]
    return []
