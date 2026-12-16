"""Evidence-backed service and authentication hints for live web scans.

This module deliberately reports fingerprints as candidates with evidence. A
banner or framework asset is a useful workflow hint, not a verified finding.
"""

from __future__ import annotations

import re
from collections import defaultdict
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit


class _PageSignals(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.links: list[dict[str, str]] = []
        self.forms: list[dict[str, Any]] = []
        self.text: list[str] = []
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value or "" for key, value in attrs}
        tag = tag.lower()
        if tag == "script":
            self.scripts.append(values.get("src", ""))
        if tag in {"a", "area"} and values.get("href"):
            self.links.append({"href": values["href"], "text": ""})
        if tag == "form":
            self._form = {
                "action": values.get("action", ""),
                "method": (values.get("method") or "GET").upper(),
                "inputs": [],
            }
        if self._form is not None and tag in {"input", "select", "textarea", "button"}:
            self._form["inputs"].append(
                {
                    "type": (values.get("type") or ("textarea" if tag == "textarea" else "text")).lower(),
                    "name": values.get("name", ""),
                    "id": values.get("id", ""),
                    "autocomplete": values.get("autocomplete", "").lower(),
                    "aria_label": values.get("aria-label", ""),
                    "placeholder": values.get("placeholder", ""),
                    "required": "required" in values or values.get("aria-required", "").lower() == "true",
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data: str) -> None:
        value = " ".join(data.split())
        if value:
            self.text.append(value)


def _signals(html: str) -> _PageSignals:
    parser = _PageSignals()
    try:
        parser.feed(str(html or "")[:1_000_000])
    except Exception:
        pass
    return parser


def fingerprint_page(
    *,
    url: str,
    status: int | None,
    headers: dict[str, Any] | None,
    html: str,
    tech_hints: list[str] | None = None,
) -> dict[str, Any]:
    """Return a bounded profile containing technologies and their evidence."""

    try:
        parts = urlsplit(url)
        query = urlencode([(key, "") for key, _value in parse_qsl(parts.query, keep_blank_values=True)])
        safe_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))
    except ValueError:
        safe_url = str(url).split("#", 1)[0].split("?", 1)[0]
    header_map = {str(key).lower(): str(value) for key, value in (headers or {}).items()}
    page = _signals(html)
    forms: list[dict[str, Any]] = []
    for form in page.forms[:100]:
        try:
            action = urljoin(url, form.get("action") or url)
            action_parts = urlsplit(action)
            if action_parts.scheme not in {"http", "https"} or not action_parts.hostname:
                continue
            action_query = urlencode(
                [(key, "") for key, _value in parse_qsl(action_parts.query, keep_blank_values=True)]
            )
            safe_action = urlunsplit(
                (action_parts.scheme, action_parts.netloc, action_parts.path or "/", action_query, "")
            )
        except ValueError:
            continue
        fields = []
        for field in form.get("inputs") or []:
            name = str(field.get("name") or "").strip()
            if not name:
                continue
            fields.append(
                {
                    "name": name[:120],
                    "type": str(field.get("type") or "text")[:40],
                    "required": bool(field.get("required")),
                    "autocomplete": str(field.get("autocomplete") or "")[:80],
                }
            )
        forms.append(
            {
                "action": safe_action[:2000],
                "method": str(form.get("method") or "GET").upper()[:16],
                "fields": fields[:100],
            }
        )
    script_text = " ".join(page.scripts).lower()
    route_text = " ".join(link.get("href", "") for link in page.links).lower()
    body_text = " ".join(page.text).lower()
    cookie_text = " ".join(value for key, value in header_map.items() if key == "set-cookie").lower()
    evidence: dict[str, list[str]] = defaultdict(list)

    def add(name: str, source: str, confidence: float = 0.7) -> None:
        entry = {"source": source, "confidence": confidence}
        if entry not in evidence[name]:
            evidence[name].append(entry)

    server = header_map.get("server", "")
    powered = header_map.get("x-powered-by", "")
    if server:
        add(server[:120], "http.server", 0.78)
    if powered:
        add(powered[:120], "http.x-powered-by", 0.88)
    for hint in tech_hints or []:
        if str(hint).strip():
            add(str(hint).strip()[:100], "httpx.tech-detect", 0.76)

    signatures = (
        ("Next.js", r"/_next/|__next_data__"),
        ("Nuxt", r"/_nuxt/|__nuxt__"),
        ("React", r"react|/static/js/"),
        ("Vue", r"vue(?:\.runtime)?|/assets/index-"),
        ("Angular", r"ng-version|angular"),
        ("WordPress", r"wp-content/|wp-includes/|wordpress"),
        ("Drupal", r"/sites/default/files/|drupal-settings-json|drupal"),
        ("Laravel", r"laravel_session|laravel"),
        ("Django", r"csrftoken|django"),
        ("Express", r"connect\.sid|express"),
        ("Spring", r"jsessionid|spring"),
    )
    searchable = " ".join((script_text, body_text[:100_000], cookie_text, powered.lower()))
    for name, pattern in signatures:
        if re.search(pattern, searchable, re.IGNORECASE):
            add(name, "page.assets-or-cookie", 0.72)

    path = urlsplit(safe_url).path.lower()
    if "graphql" in path or re.search(r"\bgraphql\b", searchable) or re.search(r"\bgraphql\b", route_text):
        add("GraphQL API", "route-or-page-content", 0.68)
    if (
        any(token in path for token in ("openapi", "swagger", "api-docs"))
        or "swagger-ui" in searchable
        or any(token in route_text for token in ("openapi", "swagger", "api-docs"))
    ):
        add("OpenAPI/Swagger", "route-or-page-content", 0.82)

    normalized_headers = {key.lower(): value for key, value in header_map.items()}
    www_auth = normalized_headers.get("www-authenticate", "")
    page_url = urlsplit(safe_url).path.lower()
    passwords = [field for form in page.forms for field in form["inputs"] if field["type"] == "password"]
    auth_link = any(re.search(r"login|log in|sign in|signin|account", link["href"], re.I) for link in page.links)
    flow: list[dict[str, Any]] = []
    if www_auth:
        flow.append({"type": "http_auth", "scheme": www_auth.split(None, 1)[0][:40], "evidence": "www-authenticate"})
    if passwords or re.search(r"/login|/signin|/sign-in|/auth/", page_url) or auth_link:
        flow.append(
            {
                "type": "browser_login",
                "confidence": 0.9 if passwords else 0.62,
                "evidence": "password-field" if passwords else "login-path-or-link",
            }
        )
    otp_fields = [
        field
        for form in page.forms
        for field in form["inputs"]
        if field["type"] in {"text", "tel", "number"}
        and (
            field.get("autocomplete") == "one-time-code"
            or re.search(
                r"one.?time|\botp\b|verification.?code|security.?code|authenticator.?code",
                " ".join(str(field.get(key) or "") for key in ("name", "id", "aria_label", "placeholder")),
                re.IGNORECASE,
            )
        )
    ]
    if otp_fields:
        flow.append({"type": "one_time_code", "confidence": 0.9, "evidence": "otp-form-control"})
    location = normalized_headers.get("location", "").lower()
    if "saml" in location or "sso" in location or "oauth" in location or "authorize" in location:
        flow.append({"type": "federated_login", "confidence": 0.82, "evidence": "redirect-location"})

    technologies = [
        {
            "name": name,
            "confidence": round(max(item["confidence"] for item in sources), 2),
            "evidence": sources,
        }
        for name, sources in sorted(evidence.items())
    ]
    kind = (
        "api" if any(item["name"] in {"GraphQL API", "OpenAPI/Swagger"} for item in technologies) else "web_application"
    )
    if any(item["name"] in {"Next.js", "Nuxt", "React", "Vue", "Angular"} for item in technologies):
        kind = "spa_or_hybrid"
    if any(item["name"] in {"WordPress", "Drupal"} for item in technologies):
        kind = "cms"

    return {
        "url": safe_url[:2000],
        "status": status,
        "kind": kind,
        "technologies": technologies,
        "forms": forms,
        "auth_flows": flow,
        "login_detected": bool(flow),
        "observed_at": None,
    }


def merge_profiles(profiles: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge page profiles without retaining response bodies or secret values."""

    technologies: dict[str, dict[str, Any]] = {}
    auth_flows: dict[tuple[str, str], dict[str, Any]] = {}
    pages: list[dict[str, Any]] = []
    forms: dict[tuple[str, str], dict[str, Any]] = {}
    for profile in profiles:
        if not isinstance(profile, dict):
            continue
        if profile.get("url"):
            pages.append(
                {
                    "url": str(profile["url"])[:2000],
                    "status": profile.get("status"),
                    "forms": profile.get("forms") if isinstance(profile.get("forms"), list) else [],
                }
            )
        for form in profile.get("forms") or []:
            if not isinstance(form, dict):
                continue
            action = str(form.get("action") or "")[:2000]
            method = str(form.get("method") or "GET").upper()[:16]
            if not action:
                continue
            key = (method, action)
            existing = forms.setdefault(key, {"action": action, "method": method, "fields": []})
            field_names = {item.get("name") for item in existing["fields"] if isinstance(item, dict)}
            for field in form.get("fields") or []:
                if isinstance(field, dict) and field.get("name") not in field_names and len(existing["fields"]) < 100:
                    existing["fields"].append(field)
                    field_names.add(field.get("name"))
        for item in profile.get("technologies") or []:
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            current = technologies.setdefault(name, {"name": name, "confidence": 0, "evidence": []})
            current["confidence"] = max(float(current["confidence"]), float(item.get("confidence") or 0))
            for evidence in item.get("evidence") or []:
                if evidence not in current["evidence"]:
                    current["evidence"].append(evidence)
        for flow in profile.get("auth_flows") or []:
            key = (str(flow.get("type") or "unknown"), str(profile.get("url") or ""))
            auth_flows[key] = {**flow, "url": key[1][:2000]}

    names = {item["name"] for item in technologies.values()}
    workflow_hints = ["general_web"]
    if "GraphQL API" in names:
        workflow_hints.append("graphql_api")
    if "OpenAPI/Swagger" in names:
        workflow_hints.append("openapi_api")
    if names & {"WordPress", "Drupal"}:
        workflow_hints.append("cms")
    if names & {"Next.js", "Nuxt", "React", "Vue", "Angular"}:
        workflow_hints.append("spa")
    return {
        "technologies": sorted(technologies.values(), key=lambda item: (-item["confidence"], item["name"])),
        "auth_flows": list(auth_flows.values()),
        "forms": list(forms.values()),
        "login_detected": bool(auth_flows),
        "workflow_hints": workflow_hints,
        "pages_checked": pages,
        "coverage_gaps": [],
    }
