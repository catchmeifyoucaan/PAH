"""Phase 3: deterministic replay validators for web campaign findings.

A solver's claim is not a vulnerability. Each validator below re-issues a
controlled request and decides from observable behaviour whether the claim
holds. Outcomes are deliberately conservative: only a redirected Location, a
boolean differential, or a traversal canary can confirm; reflected-but-not-
executed input is a *signal*, and classes that need two auth profiles are left
inconclusive rather than guessed at.

Validators only run against attackable hosts in the frozen scope policy, and
their requests go through the same proxy env as solver traffic.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any
from uuid import uuid4

from .web_scope import is_protected_url, scope_state

TESTING_HEADER = "X-Kritt-Testing"
TESTING_VALUE = "open-kritt"
MAX_BODY = 200_000
# Evidence artifacts keep a short response snapshot so an operator can inspect
# what proved a finding. Full bodies stay out of Postgres; this is capped hard.
BODY_PREVIEW_CHARS = 1_200
REQUEST_TIMEOUT_SECONDS = 12
_SENSITIVE_QUERY_KEY = re.compile(
    r"token|secret|password|passwd|auth|session|email|otp|code|credential|api.?key|jwt", re.I
)
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:password|passwd|token|secret|authorization|api[_-]?key|client[_-]?secret|session[_-]?id)\b\s*[:=]\s*)([^\s,;&\"']+)"
)
_CARD_NUMBER = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_PHONE = re.compile(r"(?<!\w)(?:\+?\d[ .()-]?){9,15}(?!\w)")
_OAST_PATH_TOKEN = re.compile(r"(?i)(/oast/)[a-f0-9]{24}(?=/|$)")
_URL = re.compile(r"https?://[^\s\"'<>]+", re.I)


@dataclass
class ValidationOutcome:
    status: str
    confidence: str
    detail: str
    requests: list[dict[str, Any]] = field(default_factory=list)
    proof: dict[str, Any] = field(default_factory=dict)

    @property
    def confirmed(self) -> bool:
        return self.status == "confirmed"

    def artifact(self, finding: dict[str, Any], task: dict[str, Any]) -> dict[str, Any]:
        return {
            "kind": "web_validation",
            "vuln_class": task.get("vuln_class"),
            "title": redact_sensitive_text(finding.get("title")),
            "url": redact_sensitive_url(str(finding.get("url") or "")),
            "parameter": redact_sensitive_text(finding.get("parameter")),
            "status": self.status,
            "confidence": self.confidence,
            "detail": redact_sensitive_text(self.detail),
            "requests": self.requests,
            "proof": self.proof,
            "captured_at": datetime.now(timezone.utc).isoformat(),
        }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_fetch(
    url: str,
    *,
    method: str = "GET",
    follow: bool = True,
    timeout: int = REQUEST_TIMEOUT_SECONDS,
    proxy_url: str | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    request_headers = {TESTING_HEADER: TESTING_VALUE, **(headers or {})}
    request = urllib.request.Request(url, method=method, headers=request_headers)
    handlers: list[Any] = []
    if not follow:
        handlers.append(_NoRedirect())
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    opener = urllib.request.build_opener(*handlers) if handlers else urllib.request.build_opener()
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_BODY).decode("utf-8", "replace")
            return {"status": response.status, "headers": dict(response.headers), "body": body, "url": response.url}
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_BODY).decode("utf-8", "replace") if exc.fp else ""
        return {"status": exc.code, "headers": dict(exc.headers or {}), "body": body, "url": url}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"status": 0, "headers": {}, "body": "", "url": url, "error": str(exc)}


def _record(url: str, response: dict[str, Any]) -> dict[str, Any]:
    body = str(response.get("body") or "")
    safe_preview = redact_sensitive_text(body[:BODY_PREVIEW_CHARS]) if body else None
    return {
        "url": redact_sensitive_url(url),
        "status": response.get("status"),
        "length": len(body),
        "sha256": hashlib.sha256(redact_sensitive_text(body, max_chars=20_000).encode("utf-8", "replace")).hexdigest()
        if body
        else None,
        "error": redact_sensitive_text(response.get("error")) if response.get("error") else None,
        "body_preview": safe_preview,
        "body_preview_redacted": bool(safe_preview and safe_preview != body[:BODY_PREVIEW_CHARS]),
    }


def redact_sensitive_text(value: Any, *, max_chars: int = BODY_PREVIEW_CHARS) -> str:
    """Redact common secrets and personal identifiers before evidence persistence."""

    text = str(value or "")

    def redact_url(match: re.Match[str]) -> str:
        candidate = match.group(0)
        trailing = ""
        while candidate and candidate[-1] in ".,);]}":
            trailing = candidate[-1] + trailing
            candidate = candidate[:-1]
        return redact_sensitive_url(candidate) + trailing

    text = _URL.sub(redact_url, text)
    text = _BEARER.sub(lambda match: f"{match.group(1)} [REDACTED]", text)
    text = _JWT.sub("[REDACTED_JWT]", text)
    text = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
    text = _EMAIL.sub("[REDACTED_EMAIL]", text)
    text = _CARD_NUMBER.sub("[REDACTED_NUMBER]", text)
    text = _PHONE.sub("[REDACTED_NUMBER]", text)
    return text[: max(0, int(max_chars))]


def redact_sensitive_url(url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(str(url))
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        if parsed.username or parsed.password:
            host = f"[REDACTED]@{host}"
        query = [
            (key, "[REDACTED]" if _SENSITIVE_QUERY_KEY.search(key) else value)
            for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        ]
        return urllib.parse.urlunsplit(
            (
                parsed.scheme,
                host,
                _OAST_PATH_TOKEN.sub(r"\1[REDACTED]", _EMAIL.sub("[REDACTED_EMAIL]", parsed.path)),
                urllib.parse.urlencode(query),
                "",
            )
        )
    except (TypeError, ValueError):
        return "[REDACTED_URL]"


def _with_param(url: str, name: str, value: str) -> str | None:
    if not name:
        return None
    parsed = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    replaced = False
    next_pairs = []
    for key, existing in pairs:
        if key == name and not replaced:
            next_pairs.append((key, value))
            replaced = True
        else:
            next_pairs.append((key, existing))
    if not replaced:
        next_pairs.append((name, value))
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(next_pairs), ""))


def _current_param(url: str, name: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        if key == name:
            return value
    return ""


def _marker(prefix: str) -> str:
    return f"{prefix}{uuid4().hex[:10]}"


def _fetch_with(
    fetch: Callable[..., dict[str, Any]],
    url: str,
    *,
    headers: dict[str, str] | None = None,
    follow: bool = True,
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"method": "GET", "follow": follow}
    if headers:
        kwargs["headers"] = headers
    try:
        return fetch(url, **kwargs)
    except TypeError:
        kwargs.pop("headers", None)
        return fetch(url, **kwargs)


def _same_origin_fetch(fetch: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
    """Follow at most one same-origin redirect; never forward auth to another host."""

    def scoped(url: str, **kwargs):
        follow = bool(kwargs.pop("follow", True))
        headers = kwargs.get("headers")
        first = _fetch_with(fetch, url, headers=headers, follow=False)
        status = int(first.get("status") or 0)
        if not follow or status not in {301, 302, 303, 307, 308}:
            return first
        location = next(
            (str(value) for key, value in (first.get("headers") or {}).items() if str(key).lower() == "location"),
            "",
        )
        if not location:
            return first
        target = urllib.parse.urljoin(url, location)
        try:
            source_parts = urllib.parse.urlsplit(url)
            target_parts = urllib.parse.urlsplit(target)
            same_origin = (source_parts.scheme.lower(), source_parts.hostname, source_parts.port) == (
                target_parts.scheme.lower(),
                target_parts.hostname,
                target_parts.port,
            )
        except ValueError:
            same_origin = False
        if not same_origin:
            return first
        return _fetch_with(fetch, target, headers=headers, follow=False)

    return scoped


def _with_auth_headers(
    fetch: Callable[..., dict[str, Any]],
    auth_headers: dict[str, str] | None,
) -> Callable[..., dict[str, Any]]:
    safe_fetch = _same_origin_fetch(fetch)
    if not auth_headers:
        return safe_fetch

    def authenticated(url: str, **kwargs):
        headers = dict(auth_headers)
        headers.update(kwargs.pop("headers", {}) or {})
        return safe_fetch(url, headers=headers, **kwargs)

    return authenticated


def _install_origin_headers(page, target_url: str, headers: dict[str, str] | None) -> None:
    if not headers:
        return
    try:
        target = urllib.parse.urlsplit(target_url)
        target_port = target.port or (443 if target.scheme.lower() == "https" else 80)
        target_origin = (target.scheme.lower(), (target.hostname or "").lower(), target_port)
    except ValueError:
        return
    safe_headers = {
        str(name): str(value)
        for name, value in headers.items()
        if re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}", str(name))
        and "\r" not in str(value)
        and "\n" not in str(value)
    }
    if not safe_headers:
        return

    def apply(route):
        request = route.request
        try:
            parts = urllib.parse.urlsplit(request.url)
            port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
            origin = (parts.scheme.lower(), (parts.hostname or "").lower(), port)
        except ValueError:
            origin = None
        if origin == target_origin:
            merged = dict(request.headers)
            merged.update(safe_headers)
            return route.continue_(headers=merged)
        return route.continue_()

    page.route("**/*", apply)


def _browser_xss(
    url: str,
    proxy_url: str | None = None,
    headers: dict[str, str] | None = None,
) -> bool | None:
    """Execute a reflected payload in headless Chromium when Playwright exists."""

    if not proxy_url:
        return None
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, proxy={"server": proxy_url})
            try:
                page = browser.new_page()
                _install_origin_headers(page, url, headers)
                page.goto(url, wait_until="load", timeout=15_000)
                page.wait_for_timeout(750)
                return bool(page.evaluate("window.__kritt_xss === 1"))
            finally:
                browser.close()
    except Exception:
        return None


def _browser_html_injection(
    url: str,
    tag_name: str,
    proxy_url: str | None = None,
    headers: dict[str, str] | None = None,
) -> bool | None:
    """Check whether a harmless custom-element probe becomes a DOM element."""

    if not proxy_url or not re.fullmatch(r"[a-z][a-z0-9-]{2,80}", tag_name):
        return None
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, proxy={"server": proxy_url})
            try:
                page = browser.new_page()
                _install_origin_headers(page, url, headers)
                page.goto(url, wait_until="load", timeout=15_000)
                return bool(page.locator(tag_name).count())
            finally:
                browser.close()
    except Exception:
        return None


def _scope_allows(policy: dict[str, Any], url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if not host or scope_state(policy, host) != "attackable":
        return False
    return not is_protected_url(policy, url)


def validate_finding(
    finding: dict[str, Any],
    task: dict[str, Any],
    policy: dict[str, Any],
    *,
    fetch: Callable[..., dict[str, Any]] = _http_fetch,
    proxy_url: str | None = None,
    oast: Any | None = None,
    browser: Callable[[str], bool | None] | None = None,
    html_browser: Callable[[str, str], bool | None] | None = None,
    auth_headers: dict[str, str] | None = None,
    secondary_auth_headers: dict[str, str] | None = None,
    controlled_object: dict[str, Any] | None = None,
) -> ValidationOutcome:
    """Replay one finding and return a conservative validation outcome."""

    if proxy_url and fetch is _http_fetch:
        fetch = partial(_http_fetch, proxy_url=proxy_url)
    url = str(finding.get("url") or "")
    method = str(finding.get("method") or "GET").upper()
    parameter = str(finding.get("parameter") or "")
    vuln_class = str(task.get("vuln_class") or "")
    if not url or not _scope_allows(policy, url):
        return ValidationOutcome("rejected", "unverified", "url is empty or outside the attackable scope")
    authorization_classes = {
        "idor",
        "access_control",
        "broken_function_authorization",
        "broken_object_property_authorization",
    }
    controlled_url = str((controlled_object or {}).get("url") or "")
    controlled_route_matches = False
    if controlled_url and _scope_allows(policy, controlled_url):
        try:
            finding_parts = urllib.parse.urlsplit(url)
            object_parts = urllib.parse.urlsplit(controlled_url)
            finding_keys = sorted(name for name, _value in urllib.parse.parse_qsl(finding_parts.query, keep_blank_values=True))
            object_keys = sorted(name for name, _value in urllib.parse.parse_qsl(object_parts.query, keep_blank_values=True))
            controlled_route_matches = (
                finding_parts.scheme.lower() == object_parts.scheme.lower()
                and finding_parts.netloc.lower() == object_parts.netloc.lower()
                and finding_parts.path == object_parts.path
                and finding_keys == object_keys
            )
        except ValueError:
            controlled_route_matches = False
    if method not in {"GET", "HEAD"} or (not parameter and not (vuln_class in authorization_classes and controlled_route_matches)):
        return ValidationOutcome(
            "inconclusive",
            "unverified",
            "replay requires a GET/HEAD request with a named parameter or an exact configured controlled-object route",
        )

    safe_fetch = _same_origin_fetch(fetch)
    if vuln_class == "open_redirect":
        return _validate_open_redirect(url, parameter, _with_auth_headers(safe_fetch, auth_headers))
    if vuln_class == "xss":
        browser_check = browser or (
            lambda target: _browser_xss(target, proxy_url=proxy_url, headers=auth_headers)
        )
        html_check = html_browser or (
            lambda target, tag: _browser_html_injection(target, tag, proxy_url=proxy_url, headers=auth_headers)
        )
        return _validate_xss(url, parameter, _with_auth_headers(safe_fetch, auth_headers), browser_check, html_check)
    if vuln_class == "sqli":
        return _validate_boolean_differential(url, parameter, _with_auth_headers(safe_fetch, auth_headers))
    if vuln_class == "path_traversal":
        return ValidationOutcome(
            "inconclusive",
            "unverified",
            "automatic traversal replay is disabled; a controlled canary fixture is required",
        )
    if vuln_class == "ssrf":
        return _validate_ssrf(url, parameter, _with_auth_headers(safe_fetch, auth_headers), oast)
    if vuln_class in authorization_classes:
        if controlled_object and not controlled_route_matches:
            return ValidationOutcome("inconclusive", "unverified", "finding URL does not match the configured controlled-object route")
        if vuln_class == "broken_object_property_authorization" and not str((controlled_object or {}).get("propertyName") or ""):
            return ValidationOutcome("inconclusive", "unverified", "property-level comparison needs a configured JSON property name")
        return _validate_access_control(
            url,
            safe_fetch,
            auth_headers,
            secondary_auth_headers,
            controlled_object=controlled_object,
        )
    return ValidationOutcome("inconclusive", "unverified", f"no deterministic validator for {vuln_class}")


def _validate_open_redirect(url: str, parameter: str, fetch: Callable[..., dict[str, Any]]) -> ValidationOutcome:
    marker = _marker("kritt-redirect-")
    target_host = f"{marker}.kritt.invalid"
    target = _with_param(url, parameter, f"https://{target_host}/")
    if not target:
        return ValidationOutcome("inconclusive", "unverified", "could not build a redirect probe")
    response = fetch(target, method="GET", follow=False)
    record = _record(target, response)
    location = ""
    for key, value in (response.get("headers") or {}).items():
        if str(key).lower() == "location":
            location = str(value)
            break
    status = int(response.get("status") or 0)
    if 300 <= status < 400 and target_host in location:
        return ValidationOutcome(
            "confirmed",
            "confirmed",
            f"Location redirects to {target_host}",
            [record],
            {
                "type": "http_redirect",
                "confirmed": True,
                "status": status,
                "location": redact_sensitive_text(location, max_chars=500),
                "marker_host": target_host,
            },
        )
    if target_host in str(response.get("body") or ""):
        return ValidationOutcome("signal", "signal", "redirect target is reflected but not issued", [record])
    return ValidationOutcome("rejected", "unverified", "no redirect or reflection observed", [record])


def _validate_xss(
    url: str,
    parameter: str,
    fetch: Callable[..., dict[str, Any]],
    browser: Callable[[str], bool | None],
    html_browser: Callable[[str, str], bool | None] | None = None,
) -> ValidationOutcome:
    marker = _marker("krittxss")
    records: list[dict[str, Any]] = []

    def content_type(response: dict[str, Any]) -> str:
        return next(
            (str(value).split(";", 1)[0].strip().lower() for key, value in (response.get("headers") or {}).items()
             if str(key).lower() == "content-type"),
            "",
        )

    baseline = fetch(url, method="GET", follow=True)
    records.append(_record(url, baseline))
    if int(baseline.get("status") or 0) <= 0:
        return ValidationOutcome("inconclusive", "unverified", "baseline request did not complete", records)
    if content_type(baseline) not in {"text/html", "application/xhtml+xml"}:
        return ValidationOutcome(
            "rejected",
            "unverified",
            f"response content type is {content_type(baseline) or 'unknown'}; no HTML probe was sent",
            records,
            {"type": "content_type_gate", "html_probe_sent": False},
        )

    reflection = _with_param(url, parameter, marker)
    if not reflection:
        return ValidationOutcome("inconclusive", "unverified", "could not build a reflection probe", records)
    reflected = fetch(reflection, method="GET", follow=True)
    records.append(_record(reflection, reflected))
    if content_type(reflected) not in {"text/html", "application/xhtml+xml"}:
        return ValidationOutcome(
            "inconclusive", "unverified", "reflection response changed to a non-HTML content type", records
        )
    if marker not in str(reflected.get("body") or ""):
        return ValidationOutcome("rejected", "unverified", "harmless marker was not reflected", records)

    tag_name = f"kritt-{marker}"
    html_payload = f"<{tag_name}>{marker}</{tag_name}>"
    html_target = _with_param(url, parameter, html_payload)
    if not html_target:
        return ValidationOutcome("inconclusive", "unverified", "could not build the HTML interpretation probe", records)
    html_response = fetch(html_target, method="GET", follow=True)
    records.append(_record(html_target, html_response))
    if content_type(html_response) not in {"text/html", "application/xhtml+xml"}:
        return ValidationOutcome("inconclusive", "unverified", "HTML probe response changed to a non-HTML content type", records)
    if marker not in str(html_response.get("body") or ""):
        return ValidationOutcome("rejected", "unverified", "plain HTML marker was not reflected", records)

    interpreted = html_browser(html_target, tag_name) if html_browser is not None else None
    if interpreted is None:
        return ValidationOutcome(
            "inconclusive",
            "unverified",
            "HTML reflection was observed, but a browser DOM check is unavailable",
            records,
            {"type": "html_reflection", "dom_interpretation": "not_evaluated"},
        )
    if interpreted is not True:
        return ValidationOutcome(
            "rejected",
            "unverified",
            "reflected markup did not become an HTML element in Chromium",
            records,
            {"type": "html_reflection", "dom_interpretation": "text_or_encoded"},
        )

    executable = _with_param(url, parameter, '<img src=x onerror="window.__kritt_xss=1">')
    if not executable:
        return ValidationOutcome("inconclusive", "unverified", "could not build the execution probe", records)
    execution_response = fetch(executable, method="GET", follow=True)
    records.append(_record(executable, execution_response))
    if content_type(execution_response) not in {"text/html", "application/xhtml+xml"}:
        return ValidationOutcome("inconclusive", "unverified", "execution response changed to a non-HTML content type", records)
    executed = browser(executable)
    if executed is True:
        return ValidationOutcome(
            "confirmed",
            "confirmed",
            "context-fit event handler executed in headless Chromium after HTML interpretation was confirmed",
            records,
            {
                "type": "browser_execution",
                "confirmed": True,
                "browser": "chromium",
                "execution_marker": "window.__kritt_xss === 1",
                "stages": ["html_content_type", "harmless_reflection", "html_dom_interpretation", "event_handler_execution"],
            },
        )
    return ValidationOutcome(
        "signal",
        "signal",
        "reflected input became HTML, but browser execution was not confirmed",
        records,
        {"type": "html_reflection", "dom_interpretation": "confirmed", "execution": "not_confirmed"},
    )


def _validate_ssrf(
    url: str,
    parameter: str,
    fetch: Callable[..., dict[str, Any]],
    oast: Any | None,
) -> ValidationOutcome:
    if oast is None:
        return ValidationOutcome(
            "inconclusive",
            "unverified",
            "SSRF needs an out-of-band callback listener; none is running",
        )
    token = oast.register()
    target = _with_param(url, parameter, oast.url(token))
    if not target:
        return ValidationOutcome("inconclusive", "unverified", "could not build an SSRF probe")
    response = fetch(target, method="GET", follow=True)
    record = _record(target, response)
    hit = oast.wait(token, timeout=float(os.getenv("KRITT_OAST_WAIT", "4")))
    if hit is not None:
        return ValidationOutcome(
            "confirmed",
            "confirmed",
            f"target called back from {hit.method} {hit.path}",
            [record],
            {
                "type": "oast_callback",
                "confirmed": True,
                "listener": "operator_controlled",
                "method": str(hit.method)[:20],
            },
        )
    return ValidationOutcome("rejected", "unverified", "no out-of-band callback arrived", [record])


def _validate_access_control(
    url: str,
    fetch: Callable[..., dict[str, Any]],
    auth_headers: dict[str, str] | None,
    secondary_auth_headers: dict[str, str] | None = None,
    *,
    controlled_object: dict[str, Any] | None = None,
) -> ValidationOutcome:
    if auth_headers and secondary_auth_headers:
        marker = str((controlled_object or {}).get("responseMarker") or "")
        if not marker:
            return ValidationOutcome(
                "inconclusive",
                "unverified",
                "role comparison needs an operator-supplied marker from a controlled test object; matching responses alone are not proof",
            )
        first = _fetch_with(fetch, url, headers=auth_headers)
        second = _fetch_with(fetch, url, headers=secondary_auth_headers)
        records = [_record(url, first), _record(url, second)]
        first_status = int(first.get("status") or 0)
        second_status = int(second.get("status") or 0)
        owner_body = str(first.get("body") or "")
        other_body = str(second.get("body") or "")
        property_name = str((controlled_object or {}).get("propertyName") or "")
        if property_name:
            def field_value(body: str) -> Any:
                try:
                    value: Any = json.loads(body)
                except (TypeError, json.JSONDecodeError):
                    return None
                for part in property_name.split("."):
                    if isinstance(value, dict):
                        value = value.get(part)
                    elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
                        value = value[int(part)]
                    else:
                        return None
                return value

            owner_value = field_value(owner_body)
            other_value = field_value(other_body)
            if first_status != 200 or owner_value != marker:
                return ValidationOutcome(
                    "inconclusive",
                    "unverified",
                    "owner identity did not return the supplied marker in the configured JSON property",
                    records,
                )
            if second_status == 200 and other_value == marker:
                return ValidationOutcome(
                    "confirmed",
                    "confirmed",
                    "the operator-supplied property marker was returned to a different configured test identity",
                    records,
                    {
                        "type": "controlled_property_marker",
                        "confirmed": True,
                        "property_name": property_name,
                        "marker_sha256": hashlib.sha256(marker.encode("utf-8")).hexdigest(),
                        "owner_identity": str((controlled_object or {}).get("ownerLabel") or "")[:100],
                        "other_identity": str((controlled_object or {}).get("attackerLabel") or "")[:100],
                    },
                )
            if second_status in {401, 403, 404} or other_value != marker:
                return ValidationOutcome("rejected", "unverified", "the second test identity did not receive the configured property marker", records)
            return ValidationOutcome("inconclusive", "unverified", "the second identity response was not decisive", records)
        if first_status != 200 or marker not in owner_body:
            return ValidationOutcome(
                "inconclusive",
                "unverified",
                "owner identity did not return the supplied controlled-object marker",
                records,
            )
        if second_status == 200 and marker in other_body:
            return ValidationOutcome(
                "confirmed",
                "confirmed",
                "the operator-supplied marker from the owner-controlled object was returned to a different configured test identity",
                records,
                {
                    "type": "controlled_role_marker",
                    "confirmed": True,
                    "marker_sha256": hashlib.sha256(marker.encode("utf-8")).hexdigest(),
                    "owner_identity": str((controlled_object or {}).get("ownerLabel") or "")[:100],
                    "other_identity": str((controlled_object or {}).get("attackerLabel") or "")[:100],
                    "marker_seen_in_owner_response": True,
                    "marker_seen_in_other_response": True,
                },
            )
        if second_status in {401, 403, 404} or marker not in other_body:
            return ValidationOutcome(
                "rejected",
                "unverified",
                "the second configured test identity did not receive the owner marker",
                records,
            )
        return ValidationOutcome("inconclusive", "unverified", "the second identity response was not decisive", records)
    if not auth_headers:
        return ValidationOutcome(
            "inconclusive",
            "unverified",
            "access control needs an approved auth profile",
        )
    anonymous = _fetch_with(fetch, url)
    authenticated = _fetch_with(fetch, url, headers=auth_headers)
    records = [_record(url, anonymous), _record(url, authenticated)]
    anon_status = int(anonymous.get("status") or 0)
    auth_status = int(authenticated.get("status") or 0)
    if anon_status in {401, 403}:
        return ValidationOutcome("rejected", "unverified", "anonymous access is correctly denied", records)
    if anon_status == 200 and auth_status == 200:
        anon_body = str(anonymous.get("body") or "")
        auth_body = str(authenticated.get("body") or "")
        if anon_body and hashlib.sha256(anon_body.encode()).digest() == hashlib.sha256(auth_body.encode()).digest():
            return ValidationOutcome(
                "signal",
                "signal",
                "anonymous and authenticated responses match, but object ownership and intended access policy are unknown",
                records,
            )
    return ValidationOutcome("inconclusive", "unverified", "response difference is not decisive", records)


def _validate_boolean_differential(
    url: str,
    parameter: str,
    fetch: Callable[..., dict[str, Any]],
) -> ValidationOutcome:
    base = _current_param(url, parameter)
    true_url = _with_param(url, parameter, f"{base}' AND '1'='1")
    false_url = _with_param(url, parameter, f"{base}' AND '1'='2")
    if not true_url or not false_url:
        return ValidationOutcome("inconclusive", "unverified", "could not build boolean probes")
    true_response = fetch(true_url, method="GET", follow=True)
    false_response = fetch(false_url, method="GET", follow=True)
    true_body = str(true_response.get("body") or "")
    false_body = str(false_response.get("body") or "")
    records = [_record(true_url, true_response), _record(false_url, false_response)]
    true_status = int(true_response.get("status") or 0)
    false_status = int(false_response.get("status") or 0)
    if true_status >= 500 or false_status >= 500 or true_status in {0} or false_status in {0}:
        return ValidationOutcome("inconclusive", "unverified", "probe requests did not complete cleanly", records)
    if true_status != false_status:
        return ValidationOutcome(
            "inconclusive", "unverified", "status codes differ; not a stable boolean signal", records
        )
    longest = max(len(true_body), len(false_body), 1)
    if abs(len(true_body) - len(false_body)) / longest >= 0.05:
        return ValidationOutcome(
            "signal",
            "signal",
            "boolean payloads produced a response differential; this is a signal only and needs a safe deterministic database oracle",
            records,
        )
    return ValidationOutcome("rejected", "unverified", "boolean payloads produced indistinguishable responses", records)


def write_artifact(evidence_dir: str | Path, task_id: int, artifact: dict[str, Any]) -> str | None:
    """Persist a validation artifact next to the scan's other evidence."""

    try:
        directory = Path(evidence_dir) / "validators"
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o700)
        path = directory / f"task-{int(task_id)}-{artifact.get('vuln_class') or 'finding'}.json"
        path.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        path.chmod(0o600)
        return str(path)
    except OSError:
        return None


def validate_findings(
    findings: list[dict[str, Any]],
    task: dict[str, Any],
    policy: dict[str, Any],
    *,
    evidence_dir: str | Path | None = None,
    fetch: Callable[..., dict[str, Any]] = _http_fetch,
    proxy_url: str | None = None,
    oast: Any | None = None,
    browser: Callable[[str], bool | None] | None = None,
    auth_headers: dict[str, str] | None = None,
    secondary_auth_headers: dict[str, str] | None = None,
    controlled_object: dict[str, Any] | None = None,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Validate up to ``limit`` findings and annotate them in place."""

    if proxy_url and fetch is _http_fetch:
        fetch = partial(_http_fetch, proxy_url=proxy_url)
    safe_limit = max(0, int(limit))
    for index, finding in enumerate(findings):
        if index >= safe_limit:
            finding["validation"] = "not_tested"
            finding["confidence"] = "unverified"
            finding["validation_detail"] = f"validation budget reached ({safe_limit}); candidate remains untested"
            continue
        try:
            outcome = validate_finding(
                finding,
                task,
                policy,
                fetch=fetch,
                oast=oast,
                browser=browser,
                auth_headers=auth_headers,
                secondary_auth_headers=secondary_auth_headers,
                controlled_object=controlled_object,
            )
        except Exception as exc:  # Each candidate gets an explicit outcome; one bad validator must not hide the rest.
            finding["validation"] = "failed"
            finding["confidence"] = "unverified"
            finding["validation_detail"] = f"validator failed safely ({type(exc).__name__})"
            continue
        finding["validation"] = outcome.status
        if outcome.confirmed:
            finding["confidence"] = "confirmed"
        elif outcome.status in {"signal", "inconclusive"} and finding.get("confidence") == "unverified":
            finding["confidence"] = "signal" if outcome.status == "signal" else "unverified"
        artifact = outcome.artifact(finding, task)
        if evidence_dir and task.get("id") is not None:
            artifact["artifact_path"] = write_artifact(evidence_dir, int(task["id"]), artifact)
        finding["validation_detail"] = outcome.detail
        finding["validation_artifact"] = artifact
    return findings
