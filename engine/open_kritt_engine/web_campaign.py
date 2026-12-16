"""Phase 2: deterministic campaign planning for live web targets.

The coordinator is engine-side, not model-side. This module turns the
``http_endpoints`` recon found into focused solver tasks and normalizes what a
solver returns. It has no database or Docker imports, so planning stays
independent from execution and persistence.

A task is one endpoint x vulnerability class. Discovery can add endpoints, but
only the frozen scope policy decides which hosts are attackable.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .schema import EXTRACTOR_HELPER_FIELD
from .web_scope import is_protected_url, scope_hosts, scope_state

# Expected impact, used as the primary ordering when tasks are inserted.
CLASS_PRIORITY = {
    # Discovery expands the queue; it is not itself meaningful test coverage.
    "surface_discovery": 24,
    "authentication_session": 82,
    "broken_function_authorization": 84,
    "broken_object_property_authorization": 81,
    "command_injection": 95,
    "sqli": 90,
    "ssti": 88,
    "ssrf": 85,
    "path_traversal": 80,
    "access_control": 78,
    "idor": 75,
    "business_logic": 77,
    "mass_assignment": 76,
    "unrestricted_upload": 70,
    "csrf": 58,
    "resource_consumption": 54,
    "security_misconfiguration": 48,
    "open_redirect": 55,
    "xss": 50,
}

VULN_CLASSES = tuple(CLASS_PRIORITY)

# Short methodology hints; the full methodology lives in agent skills. Keeping
# these inline means a solver still has a usable plan when no skill pack is set.
CLASS_GUIDANCE = {
    "surface_discovery": "Map this in-scope page without attempting exploitation. Use the scoped proxy and safe GET requests to identify same-host routes, query parameters, APIs, and authentication boundaries. Return useful endpoints with methods and parameter names; never submit forms or change server state during discovery.",
    "authentication_session": "Review only the configured test identity's login, logout, recovery, MFA and session transitions. Do not guess credentials, bypass a human challenge, or expose token values. Report a flaw only with a controlled, reproducible security impact.",
    "broken_function_authorization": "Compare the same in-scope function across supplied roles. Use only operator-provided accounts and harmless operations; do not invoke destructive admin actions. Record the caller role, expected policy, observed decision, and sanitized proof.",
    "broken_object_property_authorization": "Check whether a supplied test role can read or change sensitive properties on operator-owned objects. Use controlled fixture records; do not enumerate or retrieve unrelated users' data. A property name or response difference alone is not proof.",
    "xss": "Check the baseline Content-Type first. If it is not text/html or application/xhtml+xml, do not send HTML probes. Use a harmless unique text marker; if reflected, try plain markup and confirm DOM interpretation before a context-fit event-handler probe. Inspect forms and use their actual method and named controls; do not test only URL parameters. Distinguish reflection, HTML interpretation, and script execution.",
    "sqli": "Establish a stable baseline, then use boolean and time differentials. Compare status, length and body hashes; avoid destructive statements.",
    "ssrf": "Test URL-valued parameters with a uniquely tagged external URL and look for server-side fetch behaviour. Never target internal metadata services.",
    "open_redirect": "Use a harmless external URL and inspect the redirect chain; a reflected URL string alone is not a redirect.",
    "path_traversal": "Use traversal canaries that leave a recognizable marker in the response; do not read real secrets.",
    "command_injection": "Prefer time and output markers over blind payloads; keep payloads non-destructive.",
    "idor": "Change one object identifier at a time and compare responses across objects you are authorized to touch.",
    "business_logic": "Map the flow's state and invariants, then test only permitted, reversible transitions on operator-owned fixtures. Do not make purchases, send invitations, alter real accounts, or consume production quotas.",
    "mass_assignment": "Compare accepted fields with fields the supplied role is authorized to change. Use harmless values on a controlled test object; never set admin, payment, ownership, or tenant fields on real records.",
    "csrf": "For cookie-authenticated state changes, verify whether the application binds the request to the user-intended origin and session. Use a harmless test operation only when the scope policy permits it; do not trigger real user actions.",
    "resource_consumption": "Assess rate, pagination, batch, and payload limits with a small bounded request sample. Stop at the configured budget and avoid load tests or repeated expensive operations.",
    "security_misconfiguration": "Check exposed API versions, permissive CORS, debug/error responses, unsafe methods, and security headers. Report only concrete exposure or impact, not a missing header by itself.",
    "access_control": "Compare authenticated and unauthenticated access, then try lower-privilege paths and methods.",
    "ssti": "Use arithmetic markers in template-like parameters; distinguish evaluation from mere reflection.",
    "unrestricted_upload": "Check extension/MIME enforcement with a harmless marker file; do not upload executable content.",
}


ID_PARAM_HINTS = {
    "id",
    "uid",
    "user",
    "user_id",
    "userid",
    "account",
    "account_id",
    "order",
    "order_id",
    "invoice",
    "invoice_id",
    "tenant",
    "org",
    "org_id",
    "file",
    "file_id",
    "doc",
    "document",
    "record",
    "object",
}

URL_PARAM_HINTS = {
    "url",
    "uri",
    "link",
    "next",
    "redirect",
    "redirect_uri",
    "return",
    "returnurl",
    "continue",
    "callback",
    "dest",
    "destination",
    "host",
    "target",
}
PATH_PARAM_HINTS = {"path", "file", "filename", "template", "page", "include", "dir", "folder", "doc", "document"}
COMMAND_PARAM_HINTS = {"cmd", "command", "exec", "execute", "shell", "run", "ping", "host"}
REFLECT_PARAM_HINTS = {
    "q",
    "query",
    "search",
    "s",
    "name",
    "message",
    "comment",
    "title",
    "text",
    "email",
    "username",
    "lang",
    "ref",
}
UPLOAD_HINTS = {"upload", "avatar", "attachment", "import", "file"}
ADMIN_HINTS = {"admin", "manage", "internal", "staff", "superuser", "console", "dashboard/settings"}
AUTH_HINTS = {"login", "logout", "signin", "signup", "register", "token", "oauth", "session", "password", "reset"}

WEB_FINDING_SCHEMA_VERSION = 1
SINGLE_ROUTE_SECURITY_CLASSES = frozenset(
    {
        "access_control",
        "broken_function_authorization",
        "broken_object_property_authorization",
        "idor",
        "mass_assignment",
        "business_logic",
    }
)
_UUID_PATH_SEGMENT = re.compile(r"^[0-9a-f]{8}-[0-9a-f-]{27,}$", re.IGNORECASE)
_HIGH_VALUE_PATH_HINTS = (
    "admin",
    "account",
    "billing",
    "payment",
    "checkout",
    "order",
    "transfer",
    "withdraw",
    "deposit",
    "role",
    "permission",
    "tenant",
    "organization",
    "oauth",
)


def default_budget(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return campaign scheduling controls; work volume has no campaign ceiling.

    Legacy budget fields are deliberately ignored when loading old campaigns.
    They remain in persisted rows until the next update for compatibility with
    older backend builds, but they never limit discovery, requests, or solvers.
    """

    overrides = overrides if isinstance(overrides, dict) else {}
    concurrency = overrides.get("concurrency", 1)
    if not isinstance(concurrency, (int, float)) or isinstance(concurrency, bool) or concurrency <= 0:
        concurrency = 1
    return {"concurrency": int(concurrency)}


def _text(value: Any) -> str:
    return str(value or "").strip()


def _param_names(endpoint: dict[str, Any]) -> list[str]:
    raw = endpoint.get("params")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raw = [raw]
    names: list[str] = []
    for item in raw if isinstance(raw, list) else []:
        value = _text(item)
        if value and value not in names:
            names.append(value)
    body_params = endpoint.get("body_params")
    if isinstance(body_params, str):
        try:
            body_params = json.loads(body_params)
        except json.JSONDecodeError:
            body_params = [body_params]
    for item in body_params if isinstance(body_params, list) else []:
        value = _text(item)
        if value and value not in names:
            names.append(value)
    return names


def _discovery_sources(endpoint: dict[str, Any]) -> list[str]:
    raw = endpoint.get("source") or endpoint.get("discovery_sources") or "recon"
    values = raw if isinstance(raw, list) else str(raw).split(",")
    return list(dict.fromkeys(value for item in values if (value := _text(item)))) or ["recon"]


def _path(endpoint: dict[str, Any]) -> str:
    return _text(endpoint.get("path")) or "/"


def _route_template(path: str) -> str:
    """Collapse common object identifiers so equivalent routes share one task."""

    parts = []
    for segment in path.split("/"):
        if segment.isdigit() or _UUID_PATH_SEGMENT.fullmatch(segment):
            parts.append("{id}")
        else:
            parts.append(segment)
    return "/".join(parts) or "/"


def _endpoint_url(endpoint: dict[str, Any]) -> str:
    raw = _text(endpoint.get("url"))
    try:
        parts = urlsplit(raw)
        # Keep parameter names available to the exact-route validators while
        # discarding every value from imported or discovered URLs.
        query_names = dict.fromkeys(name for name, _value in parse_qsl(parts.query, keep_blank_values=True))
        query = urlencode([(name, "") for name in query_names])
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))
    except ValueError:
        return raw.split("?", 1)[0].split("#", 1)[0]


def _route_priority(path: str, method: str, vuln_class: str) -> int:
    lowered = path.lower()
    value = 0
    if any(hint in lowered for hint in _HIGH_VALUE_PATH_HINTS):
        value += 12
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        value += 6
    if vuln_class == "surface_discovery":
        value -= 12
    return value


def _matches(path: str, hints: Iterable[str]) -> bool:
    lowered = path.lower()
    return any(hint in lowered for hint in hints)


def classify_endpoint(endpoint: dict[str, Any], target_profile: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Return the vulnerability classes worth testing on one endpoint."""

    method = _text(endpoint.get("method")).upper() or "GET"
    path = _path(endpoint)
    params = [name.lower() for name in _param_names(endpoint)]
    workflows = {str(value).lower() for value in (target_profile or {}).get("workflow_hints") or []}
    endpoint_hints = endpoint.get("workflow_hints") or endpoint.get("risk_hints") or []
    if isinstance(endpoint_hints, str):
        try:
            endpoint_hints = json.loads(endpoint_hints)
        except json.JSONDecodeError:
            endpoint_hints = [endpoint_hints]
    endpoint_workflows = (
        {str(value).lower() for value in endpoint_hints if isinstance(value, (str, int, float))}
        if isinstance(endpoint_hints, list)
        else set()
    )
    technologies = {
        str(item.get("name") or "").lower()
        for item in (target_profile or {}).get("technologies") or []
        if isinstance(item, dict)
    }
    classes: list[dict[str, Any]] = []

    def add(vuln_class: str, reason: str) -> None:
        if vuln_class not in CLASS_PRIORITY or any(item["vuln_class"] == vuln_class for item in classes):
            return
        classes.append({"vuln_class": vuln_class, "priority": CLASS_PRIORITY[vuln_class], "reason": reason})

    # Every observed route gets an active defensive check. Discovery-only work
    # maps the route but does not test it; this baseline checks response policy,
    # headers, methods, caching, and cross-origin behavior on the actual URL.
    add("security_misconfiguration", "baseline per-route HTTP security configuration review")

    if _matches(path, ADMIN_HINTS) or any(token in path.lower() for token in ("/admin", "/manage", "/settings")):
        add("access_control", "administrative-looking path")
    if _matches(path, UPLOAD_HINTS) or method in {"PUT", "POST"} and _matches(path, {"upload", "avatar", "import"}):
        add("unrestricted_upload", "upload-shaped endpoint")
    if _matches(path, AUTH_HINTS):
        add("access_control", "authentication endpoint")
        add("authentication_session", "authentication or session-shaped endpoint")

    # Numeric path segments and object-ish params are IDOR candidates.
    segments = [part for part in path.replace("?", "/").split("/") if part]
    if any(segment.isdigit() for segment in segments) or any(name in ID_PARAM_HINTS for name in params):
        add("idor", "object identifier in path or parameters")
        add(
            "broken_object_property_authorization",
            "object identifier may expose a property-level authorization boundary",
        )

    if _matches(path, ADMIN_HINTS) or any(token in path.lower() for token in ("/admin", "/manage", "/settings")):
        add("broken_function_authorization", "privileged-looking function")

    sensitive_fields = {"role", "is_admin", "admin", "owner", "tenant", "account_id", "price", "amount", "status"}
    if any(name in sensitive_fields for name in params):
        add("mass_assignment", "sensitive property or workflow field")
        add("business_logic", "business-state or ownership field")

    if params:
        add("xss", "parameterized route requires reflected and stored input review")
        add("sqli", "parameterized route requires query and body injection review")

    for name in params:
        if name in {item.lower() for item in URL_PARAM_HINTS}:
            add("ssrf", f"URL-valued parameter {name}")
            add("open_redirect", f"redirect-shaped parameter {name}")
        if name in PATH_PARAM_HINTS:
            add("path_traversal", f"path-valued parameter {name}")
            add("ssti", f"template-shaped parameter {name}")
        if name in COMMAND_PARAM_HINTS:
            add("command_injection", f"command-shaped parameter {name}")
        if name in REFLECT_PARAM_HINTS:
            add("xss", f"reflected parameter {name}")
            add("sqli", f"query parameter {name}")

    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        add("access_control", "state-changing endpoint")
        add("business_logic", "state-changing endpoint should preserve workflow invariants")
    raw_auth_profiles = endpoint.get("auth_profiles")
    has_auth_context = (
        bool(raw_auth_profiles) or bool(endpoint.get("auth_required")) or bool(endpoint.get("auth_profile"))
    )
    if method in {"POST", "PUT", "PATCH", "DELETE"} and has_auth_context:
        add("csrf", "cookie-authenticated state-changing route")
    if any(name in {"limit", "page_size", "pagesize", "batch", "count", "per_page"} for name in params):
        add("resource_consumption", "caller-controlled list or batch size")
    if method == "OPTIONS" or "cors" in path.lower() or "callback" in params:
        add("security_misconfiguration", "cross-origin or callback behavior")
    # A target may contain GraphQL, but that does not make every route a
    # GraphQL operation. Apply the expanded authorization fanout only to the
    # observed GraphQL endpoint or an endpoint-specific inventory hint.
    if "graphql" in path.lower() or "graphql_api" in endpoint_workflows:
        add("access_control", "GraphQL operation needs role and object authorization checks")
        add("idor", "GraphQL API can expose object-level authorization gaps")
        add("broken_object_property_authorization", "GraphQL fields need property-level authorization checks")
        add("broken_function_authorization", "GraphQL operations need function-level role checks")
    if "controlled_test_object" in endpoint_workflows:
        add("access_control", "operator supplied a controlled test object and two role identities")
        add("idor", "operator supplied a controlled object for a safe ownership comparison")
        add(
            "broken_object_property_authorization",
            "operator supplied a controlled object for a property-level comparison",
        )
    if ("openapi_api" in workflows or "openapi_api" in endpoint_workflows) and any(
        token in path.lower() for token in ("/api", "openapi", "swagger")
    ):
        add("access_control", "documented API route needs role-aware authorization checks")
        add("security_misconfiguration", "documented API version and policy surface")
    if "cms" in workflows or technologies & {"wordpress", "drupal"}:
        if any(token in path.lower() for token in ("wp-json", "wp-admin", "xmlrpc", "user/login", "jsonapi")):
            add("access_control", "CMS administrative or content API route needs authorization checks")
            add("idor", "CMS content and user APIs can expose object-level access gaps")
    if not classes:
        return []

    classes.sort(key=lambda item: item["priority"], reverse=True)
    return classes


def attackable_hosts(policy: dict[str, Any] | None) -> list[str]:
    return [item["value"] for item in scope_hosts(policy or {}) if item.get("state") == "attackable"]


def plan_tasks(surface: dict[str, Any], *, limit: int | None = None) -> list[dict[str, Any]]:
    """Create focused tasks from route families, vulnerability classes, and identities."""

    scope_policy = surface.get("scope_policy") or {}
    if not scope_hosts(scope_policy):
        return []
    targets = {int(target["id"]): target for target in surface.get("targets") or [] if target.get("id") is not None}
    target_profile = surface.get("target_profile") or {}
    workflow_hints = list(target_profile.get("workflow_hints") or [])
    technologies = [
        str(tech.get("name"))
        for tech in target_profile.get("technologies") or []
        if isinstance(tech, dict) and tech.get("name")
    ]
    tasks: list[dict[str, Any]] = []
    seen: set[tuple[int, int | None, str, str]] = set()

    for endpoint in surface.get("endpoints") or []:
        try:
            target_id = int(endpoint.get("target_id"))
            target = targets.get(target_id)
        except (TypeError, ValueError):
            target = None
            target_id = 0
        if not target:
            continue
        host = _text(target.get("value"))
        if _text(target.get("state")) != "attackable" or scope_state(scope_policy, host) != "attackable":
            continue
        endpoint_id = int(endpoint["id"]) if endpoint.get("id") is not None else None
        method = _text(endpoint.get("method")).upper() or "GET"
        url = _endpoint_url(endpoint)
        params = _param_names(endpoint)
        route = {
            "endpoint_id": endpoint_id,
            "url": url,
            "method": method,
            "path": _path(endpoint),
            "route_template": _route_template(_path(endpoint)),
            "params": params,
            "body_params": _param_names({"body_params": endpoint.get("body_params")}),
            "source": _discovery_sources(endpoint),
            "response_status": endpoint.get("response_status"),
            "observations": endpoint.get("observations") if isinstance(endpoint.get("observations"), list) else [],
            "content_type": _text(endpoint.get("content_type")) or None,
        }
        raw_profiles = endpoint.get("auth_profiles")
        if isinstance(raw_profiles, str):
            try:
                raw_profiles = json.loads(raw_profiles)
            except json.JSONDecodeError:
                raw_profiles = []
        profile_labels = list(
            dict.fromkeys(
                ["none"] + [_text(value)[:80] for value in raw_profiles if _text(value)]
                if isinstance(raw_profiles, list)
                else ["none"]
            )
        )
        explicit_profile = _text(endpoint.get("auth_profile"))[:80]
        if explicit_profile and explicit_profile not in profile_labels:
            profile_labels.append(explicit_profile)

        endpoint_classes = classify_endpoint(endpoint, target_profile)
        if not endpoint_classes:
            endpoint_classes = [
                {
                    "vuln_class": "surface_discovery",
                    "priority": CLASS_PRIORITY["surface_discovery"],
                    "reason": "Route requires an individual surface and workflow review.",
                }
            ]

        for profile_label in profile_labels:
            for item in endpoint_classes:
                vuln_class = str(item["vuln_class"])
                identity = (target_id, endpoint_id, vuln_class, profile_label)
                if identity in seen:
                    continue
                seen.add(identity)
                tasks.append(
                    {
                        "endpoint_id": endpoint_id,
                        "target_id": target_id,
                        "vuln_class": vuln_class,
                        "priority": int(item["priority"])
                        + min(9, len(params))
                        + _route_priority(route["path"], method, vuln_class),
                        "auth_profile": profile_label,
                        "input": {
                            "host": host,
                            "url": url,
                            "method": method,
                            "path": route["path"],
                            "route_template": route["route_template"],
                            "params": params,
                            "body_params": route["body_params"],
                            "discovery_sources": route["source"],
                            "content_type": route["content_type"],
                            "reason": item["reason"],
                            "workflow_hints": workflow_hints,
                            "technologies": technologies,
                            "candidate_routes": [route],
                        },
                    }
                )

    tasks.sort(key=lambda item: (int(item["priority"]), item["vuln_class"] != "surface_discovery"), reverse=True)
    families: dict[tuple[Any, ...], dict[str, Any]] = {}
    for task in tasks:
        data = task["input"]
        family = (
            task["target_id"],
            task["vuln_class"],
            task["auth_profile"],
            data["method"],
            data["route_template"],
            tuple(sorted(data["params"])),
            tuple(sorted(data["body_params"])),
            data["content_type"],
        )
        representative = families.get(family)
        if representative is None:
            data["family_member_count"] = 1
            data["family_deferred_count"] = 0
            families[family] = task
            continue
        representative_data = representative["input"]
        representative_data["family_member_count"] += 1
        if len(representative_data["candidate_routes"]) < 3:
            representative_data["candidate_routes"].extend(data["candidate_routes"])
        else:
            representative_data["family_deferred_count"] += 1
    planned = list(families.values())
    if limit is not None:
        planned = planned[: max(0, int(limit))]
    return planned


def finding_key(vuln_class: str, finding: dict[str, Any]) -> str:
    """Root-cause-ish dedupe key: class + path + parameter + title.

    Query values are dropped so the same reflection at ``?q=1`` and ``?q=2``
    dedupes to one root cause.
    """

    raw_url = _text(finding.get("url"))
    try:
        parts = urlsplit(raw_url)
        location = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))
    except ValueError:
        location = raw_url.lower()
    return "|".join(
        [
            _text(vuln_class).lower(),
            location,
            _text(finding.get("parameter")).lower(),
            _text(finding.get("title")).lower(),
        ]
    )


def lead_tasks(task: dict[str, Any], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Follow a confirmed lead instead of running a fixed checklist.

    An open redirect gives a URL the server will fetch, so it is worth testing
    for SSRF. An IDOR proves object-level access, so the same object is worth a
    deeper access-control pass. Leads are ordinary task drafts; the caller
    inserts them and the unique constraint dedupes repeats.
    """

    classes = {
        item.get("vuln_class") for item in findings if item.get("vuln_class") and item.get("validation") == "confirmed"
    }
    if not classes:
        return []
    base = dict(task)
    base_input = dict(task.get("input") or {})
    input_data = base_input
    leads: list[dict[str, Any]] = []
    if "open_redirect" in classes:
        leads.append(
            {
                **base,
                "vuln_class": "ssrf",
                "priority": min(94, int(task.get("priority") or 0)),
                "input": {**input_data, "reason": "lead: open redirect can feed a server-side fetch"},
            }
        )
    if "idor" in classes:
        leads.append(
            {
                **base,
                "vuln_class": "access_control",
                "priority": min(90, int(task.get("priority") or 0)),
                "input": {**input_data, "reason": "lead: object access suggests a missing authorization check"},
            }
        )
    return leads


def target_health(statuses: list[int], *, minimum: int = 10, failure_ratio: float = 0.4) -> str | None:
    """Flag a degraded response wave for telemetry without stopping other work."""

    observed = [int(status) for status in statuses if isinstance(status, int) or str(status).isdigit()]
    if len(observed) < minimum:
        return None
    failures = sum(1 for status in observed if status >= 500 or status == 0)
    if failures / len(observed) >= failure_ratio:
        return "target_degraded"
    return None


def stop_reason(
    counters: dict[str, Any],
    budget: dict[str, Any] | None,
    *,
    started_at: datetime | str | None = None,
    now: datetime | None = None,
) -> str | None:
    """Campaign counters are telemetry; they never terminate queued work."""

    del counters, budget, started_at, now
    return None


def _finding(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    title = _text(item.get("title"))
    url = _text(item.get("url"))
    description = _text(item.get("description"))
    evidence = _text(item.get("evidence"))
    try:
        parsed = urlsplit(url)
        valid_url = (
            parsed.scheme.lower() in {"http", "https"}
            and bool(parsed.hostname)
            and not parsed.username
            and not parsed.password
        )
    except ValueError:
        valid_url = False
    # Never create a finding-shaped record with an invalid target or no useful
    # detail. Copy the one substantive text field to the other so both the
    # list view and the evidence tab remain populated for older render paths.
    if not title or not valid_url or not (description or evidence):
        return None
    description = description or evidence
    evidence = evidence or description
    severity = _text(item.get("severity")).lower() or "info"
    if severity not in {"critical", "high", "medium", "low", "info"}:
        severity = "info"
    return {
        "title": title[:300],
        "severity": severity,
        "url": url[:2_000],
        "method": _text(item.get("method")).upper()[:16] or "GET",
        "parameter": _text(item.get("parameter"))[:200],
        "description": description[:4_000],
        "evidence": evidence[:8_000],
        "confidence": _text(item.get("confidence")).lower()
        if _text(item.get("confidence")).lower() in {"unverified", "signal", "confirmed"}
        else "unverified",
    }


def _candidate_diagnostic(item: Any, index: int) -> dict[str, Any]:
    if not isinstance(item, dict):
        return {
            "candidate_index": index,
            "stage": "normalization",
            "reason": "candidate is not an object",
            "candidate": {"value_type": type(item).__name__},
        }
    candidate = {}
    for key in ("title", "url", "severity", "method", "parameter", "description", "evidence", "confidence"):
        value = item.get(key)
        if value is None:
            continue
        candidate[key] = str(value)[:4_000] if isinstance(value, (str, int, float, bool)) else "[non-text value]"
    if not _text(item.get("title")):
        reason = "missing title"
    else:
        try:
            parsed = urlsplit(_text(item.get("url")))
            valid_url = (
                parsed.scheme.lower() in {"http", "https"}
                and bool(parsed.hostname)
                and not parsed.username
                and not parsed.password
            )
        except ValueError:
            valid_url = False
        reason = "invalid or missing target URL" if not valid_url else "missing description and evidence"
    return {"candidate_index": index, "stage": "normalization", "reason": reason, "candidate": candidate}


def _endpoint(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    url = _text(item.get("url"))
    if not url:
        return None
    params = item.get("params")
    return {
        "url": url[:2_000],
        "method": _text(item.get("method")).upper()[:16] or "GET",
        "params": [str(p) for p in params] if isinstance(params, list) else [],
        "source": "solver",
    }


def _route_key(route: dict[str, Any]) -> tuple[str, str, tuple[str, ...]] | None:
    url = _text(route.get("url"))
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    method = _text(route.get("method")).upper() or "GET"
    raw_params = route.get("params") if isinstance(route.get("params"), list) else []
    params = tuple(sorted({_text(name) for name in raw_params if _text(name)}))
    return method, urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "", "")), params


def finding_matches_task(finding: dict[str, Any], task: dict[str, Any], scope_policy: dict[str, Any]) -> bool:
    """Allow a model candidate only on an exact route in this scoped task."""

    try:
        finding_url = str(finding.get("url") or "")
        finding_parts = urlsplit(finding_url)
        finding_host = (finding_parts.hostname or "").lower()
        if (
            finding_parts.scheme.lower() not in {"http", "https"}
            or not finding_host
            or finding_parts.username
            or finding_parts.password
            or scope_state(scope_policy, finding_host) != "attackable"
            or is_protected_url(scope_policy, finding_url)
        ):
            return False
        finding_port = finding_parts.port
    except ValueError:
        return False

    task_input = task.get("input") if isinstance(task.get("input"), dict) else {}
    candidate_routes = task_input.get("candidate_routes")
    if not isinstance(candidate_routes, list) or not candidate_routes:
        candidate_routes = [task_input]
    finding_method = _text(finding.get("method")).upper() or "GET"
    finding_parameter = _text(finding.get("parameter"))
    for route in candidate_routes:
        if not isinstance(route, dict):
            continue
        try:
            route_parts = urlsplit(_text(route.get("url")))
            route_method = _text(route.get("method") or task_input.get("method")).upper() or "GET"
            raw_params = route.get("params") if isinstance(route.get("params"), list) else []
            route_params = {_text(name) for name in raw_params if _text(name)}
            route_params.update(name for name, _value in parse_qsl(route_parts.query, keep_blank_values=True))
            if (
                route_parts.scheme.lower() == finding_parts.scheme.lower()
                and (route_parts.hostname or "").lower() == finding_host
                and route_parts.port == finding_port
                and (route_parts.path or "/") == (finding_parts.path or "/")
                and route_method == finding_method
                and (not finding_parameter or finding_parameter in route_params)
            ):
                return True
        except ValueError:
            continue
    return False


CONTROLLED_OBJECT_VULN_CLASSES = {
    "idor",
    "access_control",
    "broken_function_authorization",
    "broken_object_property_authorization",
}


def controlled_object_for_task(
    controlled_objects: list[dict[str, Any]],
    task: dict[str, Any],
    *,
    owner_label: str,
    ready_labels: set[str],
) -> dict[str, Any] | None:
    """Select a configured test object when its exact route is in this task batch."""

    if _text(task.get("vuln_class")) not in CONTROLLED_OBJECT_VULN_CLASSES:
        return None
    task_input = task.get("input") if isinstance(task.get("input"), dict) else {}
    candidate_routes = task_input.get("candidate_routes")
    if not isinstance(candidate_routes, list) or not candidate_routes:
        candidate_routes = [task_input]
    route_keys = set()
    for route in candidate_routes:
        if not isinstance(route, dict):
            continue
        route_url = _text(route.get("url"))
        try:
            parts = urlsplit(route_url)
            if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
                continue
            parameter_names = {_text(name) for name in route.get("params", []) if _text(name)}
            parameter_names.update(name for name, _value in parse_qsl(parts.query, keep_blank_values=True))
            route_keys.add(
                (
                    parts.scheme.lower(),
                    (parts.hostname or "").lower(),
                    parts.port,
                    parts.path or "/",
                    tuple(sorted(parameter_names)),
                )
            )
        except (TypeError, ValueError):
            continue

    for controlled in controlled_objects:
        if not isinstance(controlled, dict):
            continue
        if (
            _text(controlled.get("ownerLabel")) != owner_label
            or _text(controlled.get("attackerLabel")) not in ready_labels
        ):
            continue
        try:
            parts = urlsplit(_text(controlled.get("url")))
            if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
                continue
            parameter_names = tuple(sorted({name for name, _value in parse_qsl(parts.query, keep_blank_values=True)}))
            key = (
                parts.scheme.lower(),
                (parts.hostname or "").lower(),
                parts.port,
                parts.path or "/",
                parameter_names,
            )
            if any(route_key[:4] == key[:4] and set(key[4]).issubset(set(route_key[4])) for route_key in route_keys):
                return controlled
        except (TypeError, ValueError):
            continue
    return None


def normalize_solver_payload(payload: Any, task: dict[str, Any] | None = None) -> dict[str, Any]:
    """Accept the first ``results`` entry and coerce it into known fields."""

    if not isinstance(payload, dict):
        return {
            "findings": [],
            "rejected_finding_candidates": 0,
            "candidate_diagnostics": [],
            "endpoints": [],
            "dead_ends": [],
            "summary": "",
            "route_outcomes": [],
        }
    results = payload.get("results")
    item = results[0] if isinstance(results, list) and results else {}
    item = item if isinstance(item, dict) else {}
    raw_findings = item.get("findings") if isinstance(item.get("findings"), list) else []
    findings = []
    candidate_diagnostics = []
    for index, value in enumerate(raw_findings):
        finding = _finding(value)
        if finding:
            finding["_candidate_index"] = index
            findings.append(finding)
        else:
            candidate_diagnostics.append(_candidate_diagnostic(value, index))
    rejected_findings = max(0, len(raw_findings) - len(findings))
    endpoints = [e for e in (_endpoint(value) for value in item.get("endpoints") or []) if e]
    dead_ends = [_text(value)[:300] for value in item.get("dead_ends") or [] if _text(value)]
    source_routes = (task or {}).get("input") or {}
    candidate_routes = source_routes.get("candidate_routes") or []
    if not candidate_routes and source_routes.get("url"):
        candidate_routes = [
            {
                "url": source_routes.get("url"),
                "method": source_routes.get("method"),
                "params": source_routes.get("params") or [],
            }
        ]
    expected = {_route_key(route): route for route in candidate_routes if isinstance(route, dict) and _route_key(route)}
    reported: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
    allowed_states = {"reviewed_no_lead", "candidate", "not_tested", "blocked"}
    for raw in item.get("route_outcomes") or []:
        if not isinstance(raw, dict):
            continue
        key = _route_key(raw)
        state = _text(raw.get("status"))
        if key not in expected or state not in allowed_states:
            continue
        route = expected[key]
        reported[key] = {
            "url": _endpoint_url(route),
            "method": key[0],
            "params": list(key[2]),
            "status": state,
            "summary": _text(raw.get("summary"))[:500],
            "provenance": "model_reported_unverified",
        }
    route_outcomes = []
    for key, route in expected.items():
        route_outcomes.append(
            reported.get(key)
            or {
                "url": _endpoint_url(route),
                "method": key[0],
                "params": list(key[2]),
                "status": "not_tested",
                "summary": "The solver did not report an outcome for this route.",
                "provenance": "coordinator",
            }
        )
    return {
        "findings": findings,
        "rejected_finding_candidates": rejected_findings,
        "candidate_diagnostics": candidate_diagnostics,
        "endpoints": endpoints,
        "dead_ends": dead_ends,
        "summary": _text(item.get("summary"))[:2_000],
        "route_outcomes": route_outcomes,
        "follow_up": {
            "continue_review": bool(item.get("continue_review")),
            "next_focus": _text(item.get("next_focus"))[:2_000],
            "evidence_basis": _text(item.get("next_focus_evidence_basis"))[:2_000],
            "stop_condition": _text(item.get("next_focus_stop_condition"))[:1_000],
        },
    }


def solver_schema() -> dict[str, Any]:
    finding = {
        "type": "object",
        "properties": {
            "title": {"type": "string"},
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
            "url": {"type": "string"},
            "method": {"type": "string"},
            "parameter": {"type": "string"},
            "description": {"type": "string"},
            "evidence": {"type": "string"},
            "confidence": {"type": "string", "enum": ["unverified", "signal", "confirmed"]},
        },
        "required": ["title", "severity", "url", "method", "parameter", "description", "evidence", "confidence"],
        "additionalProperties": False,
    }
    endpoint = {
        "type": "object",
        "properties": {
            "url": {"type": "string"},
            "method": {"type": "string"},
            "params": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["url", "method", "params"],
        "additionalProperties": False,
    }
    result = {
        "type": "object",
        "properties": {
            "summary": {"type": "string"},
            "continue_review": {"type": "boolean"},
            "next_focus": {"type": "string"},
            "next_focus_evidence_basis": {"type": "string"},
            "next_focus_stop_condition": {"type": "string"},
            "findings": {"type": "array", "items": finding},
            "endpoints": {"type": "array", "items": endpoint},
            "dead_ends": {"type": "array", "items": {"type": "string"}},
            "route_outcomes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string"},
                        "method": {"type": "string"},
                        "params": {"type": "array", "items": {"type": "string"}},
                        "status": {
                            "type": "string",
                            "enum": ["reviewed_no_lead", "candidate", "not_tested", "blocked"],
                        },
                        "summary": {"type": "string"},
                    },
                    "required": ["url", "method", "params", "status", "summary"],
                    "additionalProperties": False,
                },
            },
        },
        "required": [
            "summary",
            "continue_review",
            "next_focus",
            "next_focus_evidence_basis",
            "next_focus_stop_condition",
            "findings",
            "endpoints",
            "dead_ends",
            "route_outcomes",
        ],
        "additionalProperties": False,
    }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            EXTRACTOR_HELPER_FIELD: {"type": "boolean", "const": True},
            "stub": {"type": "boolean"},
            "stub_explanation": {"type": "string"},
            "results": {"type": "array", "maxItems": 1, "items": result},
        },
        "required": [EXTRACTOR_HELPER_FIELD, "stub", "stub_explanation", "results"],
        "additionalProperties": False,
    }


def scope_lines(policy: dict[str, Any] | None) -> str:
    rows = []
    for item in scope_hosts(policy or {}):
        rows.append(f"- {item['value']}: {item.get('state', 'blocked')}")
    return "\n".join(rows) or "- (no hosts)"


def solver_prompt(task: dict[str, Any], policy: dict[str, Any] | None, task_id: int) -> str:
    """Focused objective prompt for one task. Methodology lives in skills."""

    data = task.get("input") or {}
    params = ", ".join(data.get("params") or []) or "none"
    routes = data.get("candidate_routes") or []
    auth_profiles = task.get("auth_broker_profiles") or {}
    auth_broker_guidance = []
    if task.get("auth_broker_available"):
        auth_broker_guidance = [
            "All target HTTP requests must use the trusted `kritt-request` command; it scope-checks each hop, injects only the selected configured identity, and returns a sanitized response.",
            "Examples: `kritt-request --profile none --method GET --url 'https://target.example/api/me'` and `kritt-request --profile primary --method GET --url 'https://target.example/api/me'`.",
            "Available broker profiles: "
            + ", ".join(f"{role}={label}" for role, label in auth_profiles.items())
            + ". Never print environment variables, request credentials, or use ordinary HTTP tools for target traffic.",
            "The broker checks every URL against this scan's scope and does not follow redirects; inspect the sanitized Location and submit each allowed hop separately.",
        ]
    route_lines = [
        f"- {route.get('method', 'GET')} {route.get('url')} params={', '.join(route.get('params') or []) or 'none'}"
        for route in routes
        if isinstance(route, dict)
    ]
    family_note = (
        f"This task represents {data.get('family_member_count')} equivalent observed routes; "
        f"{data.get('family_deferred_count')} were deferred after sampling. "
        "Do not claim those deferred URLs were tested."
        if int(data.get("family_member_count") or 0) > 1
        else ""
    )
    discovery_only = task.get("vuln_class") == "surface_discovery"
    deepening = data.get("autonomous_deepening") if isinstance(data.get("autonomous_deepening"), dict) else None
    deepening_lines = []
    if deepening:
        deepening_lines = [
            f"- Autonomous follow-up pass: {str(deepening.get('pass') or 0)}",
            f"- New review focus: {str(deepening.get('focus') or '')}",
        ]
    return "\n".join(
        [
            "You are a focused web security solver working one objective in a scoped, authorized test.",
            "Stay inside the scope below. Anything else is blocked by the egress proxy and will fail.",
            "",
            "## Scope",
            scope_lines(policy),
            "",
            "## Objective",
            family_note,
            f"Task {task_id}: test for **{task['vuln_class']}**.",
            f"- URL: {data.get('url')}",
            *(["- Candidate route:", *route_lines] if route_lines else []),
            f"- Method: {data.get('method')}",
            f"- Parameters: {params}",
            f"- Why this task exists: {data.get('reason')}",
            *deepening_lines,
            f"- Auth profile: {task.get('auth_profile') or 'none'}",
            f"- Target workflows: {', '.join(data.get('workflow_hints') or []) or 'general web'}",
            f"- Detected technologies: {', '.join(data.get('technologies') or []) or 'not identified'}",
            "",
            "Use the job workspace (TARGET.json, SCOPE.json, evidence/) and the available tools.",
            (
                "The task sidecar rejects direct target HTTP: every request must go through `kritt-request`, which records method, redacted URL, parameter names, input-value count, and response status. The trace stores no submitted values."
                if task.get("request_audit_enforced")
                else "Use `kritt-request` for every target HTTP request when it is available; direct target requests remain scope-checked but cannot be attributed to this task. The trace stores field names and counts, never submitted values."
            ),
            *auth_broker_guidance,
            "## Method",
            CLASS_GUIDANCE.get(task["vuln_class"], "Probe conservatively and keep evidence for every claim."),
            "Assess the individual candidate route with this objective. Return one route_outcomes entry for it. "
            "Use reviewed_no_lead, candidate, not_tested, or blocked with a concise summary. These are your reported outcomes, not independent request verification. Never claim a route was tested if you did not inspect it.",
            "After this pass, set continue_review=true only when you have one distinct, in-scope, non-destructive test question supported by something you observed and not already attempted. Put the concrete test question in next_focus, its exact evidence basis in next_focus_evidence_basis, and a measurable safe stop condition in next_focus_stop_condition. Otherwise set continue_review=false and explain why no novel safe branch remains in the summary.",
            *(
                [
                    "This is a deeper pass after an earlier no-signal result. Follow the new review focus, avoid repeating the same payloads or requests, and return no_signal if no distinct, safe test remains.",
                ]
                if deepening
                else []
            ),
            "",
            (
                "This is a discovery-only task: do not claim vulnerabilities or submit forms. Return only additional same-host endpoints and dead ends."
                if discovery_only
                else "Only report a finding when you have a reproducible request/response or a deterministic signal."
            ),
            "Label unproven leads as confidence=unverified; do not inflate them.",
            "Record newly discovered in-scope endpoints and dead ends. Keep the final summary under 100 words.",
        ]
    )
