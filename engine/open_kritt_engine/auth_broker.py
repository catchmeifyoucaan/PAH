"""Per-task authenticated HTTP requests for isolated campaign solvers.

Credential headers stay in a read-only secret mounted only in the scope sidecar.
The model container receives a small request CLI and cannot read that file.
"""

from __future__ import annotations

import base64
import hmac
import html
import http.client
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .web_scope import decide, is_control_plane_host, redact_url_query, scope_state

AUTH_BROKER_PORT = 3130
AUTH_BROKER_PATH = "/request"
MAX_REQUEST_BYTES = 48_000
MAX_RESPONSE_BYTES = 128_000
MAX_RESPONSE_CHARS = 48_000
MAX_REQUEST_HEADERS = 40
MAX_HEADER_CHARS = 8_192
MAX_BODY_CHARS = 32_000
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_SENSITIVE_KEY_PARTS = (
    "credential",
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "csrf",
    "xsrf",
    "nonce",
    "session",
    "otp",
    "api_key",
    "apikey",
    "client_secret",
)
_SENSITIVE_TEXT = re.compile(
    r"(?i)(\b(?:access[_-]?token|refresh[_-]?token|csrf[_-]?token|xsrf[_-]?token|"
    r"client[_-]?secret|api[_-]?key|session[_-]?(?:id|token)|password|authorization)"
    r"\b\s*[:=]\s*[\"']?)[^\s\"'&,<>]{4,}"
)
_BEARER_TEXT = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")
_PROFILE_FORBIDDEN_HEADERS = {
    "host",
    "proxy-authorization",
    "content-length",
    "transfer-encoding",
    "connection",
    "x-kritt-testing",
}


class AuthBrokerError(ValueError):
    """A safe configuration error that contains no credential material."""


def auth_origin(url: str) -> str:
    """Return a canonical origin, rejecting credentials and malformed URLs."""

    try:
        parts = urllib.parse.urlsplit(str(url or ""))
        port = parts.port
    except ValueError as exc:
        raise AuthBrokerError("The authenticated task origin is invalid.") from exc
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        raise AuthBrokerError("The authenticated task origin is invalid.")
    default_port = 443 if parts.scheme.lower() == "https" else 80
    host = parts.hostname.lower().rstrip(".")
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme.lower()}://{host}:{port or default_port}"


def _validated_headers(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise AuthBrokerError("An authenticated profile has invalid headers.")
    headers: dict[str, str] = {}
    for raw_name, raw_value in raw.items():
        name = str(raw_name).strip()
        value = str(raw_value)
        if (
            not name
            or not _HEADER_NAME.fullmatch(name)
            or name.lower() in _PROFILE_FORBIDDEN_HEADERS
            or "\r" in value
            or "\n" in value
        ):
            raise AuthBrokerError("An authenticated profile has invalid headers.")
        if len(name) > 128 or len(value) > MAX_HEADER_CHARS:
            raise AuthBrokerError("An authenticated profile has oversized headers.")
        headers[name] = value
    return headers


def write_auth_broker_config(
    path: str | Path,
    *,
    token: str,
    profiles: dict[str, dict[str, Any]],
    required_profile: str | None = None,
    scan_id: int | None = None,
    task_id: int | None = None,
    task_attempt: int | None = None,
    vulnerability_class: str | None = None,
    max_requests: int | None = None,
) -> None:
    """Write one short-lived broker config outside the solver's workspace."""

    if not isinstance(token, str) or len(token) < 32:
        raise AuthBrokerError("The authenticated request capability is invalid.")
    safe_profiles: dict[str, dict[str, Any]] = {}
    for raw_name, profile in profiles.items():
        name = str(raw_name).strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name):
            raise AuthBrokerError("An authenticated broker profile name is invalid.")
        if not isinstance(profile, dict):
            continue
        if isinstance(profile.get("origins"), dict):
            origins: dict[str, dict[str, str]] = {}
            for raw_origin, raw_headers in profile["origins"].items():
                origin = auth_origin(str(raw_origin or ""))
                origins[origin] = _validated_headers(raw_headers)
            if origins:
                safe_profiles[name] = {"origins": origins}
        elif profile.get("origin"):
            safe_profiles[name] = {
                "origin": auth_origin(str(profile.get("origin") or "")),
                "headers": _validated_headers(profile.get("headers")),
            }
    if required_profile is not None and required_profile not in safe_profiles:
        raise AuthBrokerError("The required authenticated profile is unavailable to the request broker.")

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload_data: dict[str, Any] = {"token": token, "profiles": safe_profiles}
    if scan_id is not None:
        payload_data["scan_id"] = int(scan_id)
    if task_id is not None:
        payload_data["task_id"] = int(task_id)
    if task_attempt is not None:
        payload_data["task_attempt"] = int(task_attempt)
    if vulnerability_class:
        payload_data["vulnerability_class"] = str(vulnerability_class)[:96]
    if max_requests is not None:
        if not isinstance(max_requests, int) or isinstance(max_requests, bool) or max_requests < 1:
            raise AuthBrokerError("The request budget must be a positive whole number.")
        payload_data["max_requests"] = max_requests
    if required_profile is not None:
        payload_data["required_profile"] = required_profile
    payload = json.dumps(payload_data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(prefix=".auth-broker-", dir=str(target.parent))
    temporary = Path(temporary_name)
    try:
        if os.name != "nt":
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
        if os.name != "nt":
            os.chmod(target, 0o600)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _load_config(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    try:
        mode = target.stat().st_mode & 0o777
        if os.name != "nt" and mode & 0o077:
            raise AuthBrokerError("The authenticated request secret is not private.")
        raw = json.loads(target.read_text(encoding="utf-8"))
    except AuthBrokerError:
        raise
    except (OSError, json.JSONDecodeError) as exc:
        raise AuthBrokerError("The authenticated request secret is unavailable.") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("profiles"), dict):
        raise AuthBrokerError("The authenticated request secret is invalid.")
    if not isinstance(raw.get("token"), str) or len(raw["token"]) < 32:
        raise AuthBrokerError("The authenticated request capability is invalid.")
    return raw


def _secret_values(profiles: dict[str, Any]) -> list[str]:
    values: set[str] = set()
    for profile in profiles.values():
        if not isinstance(profile, dict):
            continue
        header_sets = [profile.get("headers")]
        origins = profile.get("origins")
        if isinstance(origins, dict):
            header_sets.extend(origins.values())
        for headers in header_sets:
            if not isinstance(headers, dict):
                continue
            for name, raw in headers.items():
                value = str(raw or "")
                if not value:
                    continue
                values.add(value)
                if str(name).lower() == "cookie":
                    for part in value.split(";"):
                        if "=" in part:
                            values.add(part.split("=", 1)[1].strip())
                if str(name).lower() == "authorization" and value.lower().startswith("basic "):
                    try:
                        decoded = base64.b64decode(value.split(None, 1)[1], validate=True).decode("utf-8")
                        values.add(decoded)
                        values.update(decoded.split(":", 1))
                    except (ValueError, UnicodeDecodeError):
                        pass
                elif str(name).lower() == "authorization" and value.lower().startswith("bearer "):
                    values.add(value.split(None, 1)[1])
    return sorted((value for value in values if value), key=len, reverse=True)


def _redact_known_secrets(value: str, secrets: list[str]) -> str:
    for secret in secrets:
        value = value.replace(secret, "[redacted]")
    return value


def _safe_response_headers(headers: Any, secrets: list[str], base_url: str) -> dict[str, str]:
    allowed = {"content-type", "content-length", "location", "allow", "cache-control", "etag"}
    result: dict[str, str] = {}
    for name, value in headers.items():
        lowered = str(name).lower()
        if lowered not in allowed:
            continue
        text = _redact_known_secrets(str(value), secrets)[:MAX_HEADER_CHARS]
        if lowered == "location":
            text = redact_url_query(urllib.parse.urljoin(base_url, text))
        result[lowered] = text
    return result


def _redact_json(value: Any) -> Any:
    if isinstance(value, dict):
        root: Any = {}
    elif isinstance(value, list):
        root = []
    elif isinstance(value, str):
        return _redact_text(value)
    else:
        return value

    pending = [(value, root)]
    while pending:
        source, destination = pending.pop()
        entries = source.items() if isinstance(source, dict) else enumerate(source)
        for raw_key, item in entries:
            key = str(raw_key) if isinstance(source, dict) else raw_key
            if isinstance(source, dict) and any(part in key.lower().replace("-", "_") for part in _SENSITIVE_KEY_PARTS):
                destination[key] = "[redacted]"
            elif isinstance(item, dict):
                child: dict[str, Any] = {}
                destination[key] = child
                pending.append((item, child))
            elif isinstance(item, list):
                child_list: list[Any] = [None] * len(item)
                destination[key] = child_list
                pending.append((item, child_list))
            elif isinstance(item, str):
                destination[key] = _redact_text(item)
            else:
                destination[key] = item
    return root


def _redact_text(value: str) -> str:
    text = _SENSITIVE_TEXT.sub(r"\1[redacted]", value)
    return _BEARER_TEXT.sub("Bearer [redacted]", text)


class _VisibleHTML(HTMLParser):
    """Extract visible page context while omitting scripts and form values."""

    _HIDDEN = {"script", "style", "textarea", "template", "noscript"}

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.parts: list[str] = []
        self.hidden_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        values = {str(name).lower(): str(value or "") for name, value in attrs}
        if lowered in self._HIDDEN:
            self.hidden_depth += 1
            return
        if self.hidden_depth:
            return
        if lowered == "input":
            kind = values.get("type", "text")[:32]
            name = values.get("name", "")[:120]
            self.parts.append(f" [input type={kind} name={name} value=[redacted]] ")
        elif lowered == "a" and values.get("href"):
            href = urllib.parse.urljoin(self.base_url, values["href"])
            self.parts.append(f" [link {redact_url_query(href)}] ")
        elif lowered in {"br", "p", "div", "li", "h1", "h2", "h3", "tr"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in self._HIDDEN and self.hidden_depth:
            self.hidden_depth -= 1
        elif tag.lower() in {"p", "div", "li", "h1", "h2", "h3", "tr"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.hidden_depth:
            self.parts.append(data)


def _safe_body(raw: bytes, content_type: str, base_url: str, secrets: list[str]) -> tuple[str, bool]:
    truncated = len(raw) > MAX_RESPONSE_BYTES
    body = _redact_known_secrets(raw[:MAX_RESPONSE_BYTES].decode("utf-8", errors="replace"), secrets)
    lowered_type = content_type.lower()
    textual = any(marker in lowered_type for marker in ("text/", "json", "xml", "javascript", "x-www-form-urlencoded"))
    if not textual:
        return "[non-text response omitted]", truncated
    if "json" in lowered_type:
        try:
            safe_json = json.dumps(_redact_json(json.loads(body)), ensure_ascii=False)
            truncated = truncated or len(safe_json) > MAX_RESPONSE_CHARS
            return safe_json[:MAX_RESPONSE_CHARS], truncated
        except json.JSONDecodeError:
            pass
    if "html" in content_type.lower():
        parser = _VisibleHTML(base_url)
        try:
            parser.feed(body)
            body = "".join(parser.parts)
        except Exception:
            body = "[HTML response could not be safely summarized]"
    safe_text = _redact_text(html.unescape(body))
    truncated = truncated or len(safe_text) > MAX_RESPONSE_CHARS
    return safe_text[:MAX_RESPONSE_CHARS], truncated


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Return redirects to the model. It must choose and scope-check each hop.
        return None


def _valid_request_headers(raw: Any) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > MAX_REQUEST_HEADERS:
        raise AuthBrokerError("Request headers are invalid or too numerous.")
    forbidden = {
        "authorization",
        "cookie",
        "host",
        "proxy-authorization",
        "content-length",
        "transfer-encoding",
        "connection",
        "x-kritt-testing",
    }
    headers: dict[str, str] = {}
    total = 0
    for raw_name, raw_value in raw.items():
        name = str(raw_name).strip()
        value = str(raw_value)
        if not _HEADER_NAME.fullmatch(name) or name.lower() in forbidden or "\r" in value or "\n" in value:
            raise AuthBrokerError("Request headers contain a reserved or invalid header.")
        total += len(name) + len(value)
        if len(value) > MAX_HEADER_CHARS or total > MAX_REQUEST_BYTES:
            raise AuthBrokerError("Request headers exceed the size limit.")
        headers[name] = value
    return headers


def _safe_target(url: str) -> tuple[str, str]:
    try:
        parts = urllib.parse.urlsplit(url)
        if (
            parts.scheme.lower() not in {"http", "https"}
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.fragment
        ):
            raise ValueError("invalid URL")
        host = parts.hostname.lower().rstrip(".")
        return host, auth_origin(url)
    except (ValueError, AuthBrokerError) as exc:
        raise AuthBrokerError("The target URL is invalid.") from exc


def _fetch_through_scope_proxy(
    *,
    url: str,
    method: str,
    headers: dict[str, str],
    body: bytes | None,
    proxy_url: str,
    profiles: dict[str, Any],
) -> dict[str, Any]:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}),
        _NoRedirect(),
    )
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(request, timeout=20) as response:
            response_headers = response.headers
            content = response.read(MAX_RESPONSE_BYTES + 1)
            status = int(response.status)
    except urllib.error.HTTPError as response:
        response_headers = response.headers or {}
        content = response.read(MAX_RESPONSE_BYTES + 1) if response.fp else b""
        status = int(response.code)
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        raise AuthBrokerError("The scoped target request could not be completed.") from exc

    content_type = str(response_headers.get("content-type") or "")
    profile_secrets = _secret_values(profiles)
    safe_body, truncated = _safe_body(content, content_type, url, profile_secrets)
    return {
        "status": status,
        "url": redact_url_query(url),
        "headers": _safe_response_headers(response_headers, profile_secrets, url),
        "body": safe_body,
        "truncated": truncated,
        "response_bytes": len(content),
    }


def _body_parameter_summary(body: bytes | None, content_type: str) -> tuple[list[str], int]:
    """Record field names and submitted-value counts without retaining values."""

    if not body:
        return [], 0
    text = body.decode("utf-8", errors="replace")
    names: list[str] = []
    value_count = 0
    if "json" in content_type.lower():
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            return [], 0

        pending = [value]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                for key, nested in item.items():
                    key_text = str(key)
                    if key_text and key_text not in names:
                        names.append(key_text)
                    pending.append(nested)
            elif isinstance(item, list):
                pending.extend(item)
            elif item is not None and item != "":
                value_count += 1
    elif "application/x-www-form-urlencoded" in content_type.lower():
        pairs = urllib.parse.parse_qsl(text, keep_blank_values=True)
        names = list(dict.fromkeys(name for name, _value in pairs))
        value_count = sum(1 for _name, value in pairs if value != "")
    return names, value_count


class _BrokerHandler(BaseHTTPRequestHandler):
    server_version = "open-kritt-auth-broker"
    protocol_version = "HTTP/1.1"
    policy: dict[str, Any] = {}
    config: dict[str, Any] = {}
    proxy_url = ""
    log_path: Path | None = None
    log_lock = threading.Lock()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _respond(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _log(
        self,
        *,
        method: str,
        url: str,
        host: str,
        status: int,
        allowed: bool,
        reason: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        if self.log_path is None:
            return
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "method": method,
            "target": redact_url_query(url),
            "host": host,
            "state": "attackable" if allowed else "blocked",
            "allowed": allowed,
            "status": status,
            "reason": reason,
            "transport": "authenticated_request_broker",
            "request_id": str(time.time_ns()),
            "scan_id": self.config.get("scan_id"),
            "task_id": self.config.get("task_id"),
            "task_attempt": self.config.get("task_attempt"),
            "vulnerability_class": self.config.get("vulnerability_class"),
        }
        if details:
            entry.update(details)
        line = json.dumps(entry, sort_keys=True) + "\n"
        with self.log_lock:
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != AUTH_BROKER_PATH:
            self._respond(404, {"error": "unknown broker route"})
            return
        if self.headers.get_content_type().lower() != "application/json":
            self._respond(415, {"error": "application/json is required"})
            return
        token = str(self.config.get("token") or "")
        supplied = self.headers.get("Authorization", "")
        prefix = "Bearer "
        if not supplied.startswith(prefix) or not hmac.compare_digest(supplied[len(prefix) :], token):
            self._respond(403, {"error": "request capability rejected"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._respond(400, {"error": "request length is invalid"})
            return
        if length <= 0 or length > MAX_REQUEST_BYTES:
            self._respond(413, {"error": "request exceeds the broker limit"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("invalid request")
            result = self._dispatch(payload)
            self._respond(200, result)
        except AuthBrokerError as exc:
            status = 429 if str(exc) == "The agent request budget is exhausted for this turn." else 403
            self._respond(status, {"error": str(exc)})
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            self._respond(400, {"error": "request JSON is invalid"})

    def _dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
        url = str(payload.get("url") or "")
        method = str(payload.get("method") or "GET").upper()
        profile_name = str(payload.get("profile") or "none")
        body_value = payload.get("body")
        body = body_value.encode("utf-8") if isinstance(body_value, str) else None
        headers = _valid_request_headers(payload.get("headers"))
        query_pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)
        query_names = list(dict.fromkeys(name for name, _value in query_pairs))
        body_names, body_value_count = _body_parameter_summary(
            body, str(headers.get("Content-Type") or headers.get("content-type") or "")
        )
        request_details = {
            "auth_profile": profile_name,
            "query_parameter_names": query_names,
            "body_parameter_names": body_names,
            "request_body_bytes": len(body or b""),
            "input_field_count": len(set(query_names) | set(body_names)),
            "parameter_value_count": sum(1 for _name, value in query_pairs if value != "") + body_value_count,
            "request_count": 1,
        }
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise AuthBrokerError("The request method is unsupported.")
        host, origin = _safe_target(url)
        if is_control_plane_host(host) or scope_state(self.policy, host) != "attackable":
            self._log(
                method=method,
                url=url,
                host=host,
                status=403,
                allowed=False,
                reason="host is not attackable",
                details=request_details,
            )
            raise AuthBrokerError("The requested host is not an attackable target in this scan.")
        decision = decide(self.policy, url=url, host=host, method=method)
        if not decision.allowed:
            self._log(method=method, url=url, host=host, status=403, allowed=False, reason=decision.reason)
            raise AuthBrokerError("The request is blocked by this scan's scope policy.")

        profile_name = str(payload.get("profile") or "none")
        required_profile = str(self.config.get("required_profile") or "")
        if required_profile and profile_name != required_profile:
            self._log(
                method=method,
                url=url,
                host=host,
                status=403,
                allowed=False,
                reason="required test identity was not selected",
                details=request_details,
            )
            raise AuthBrokerError("This follow-up requires its pinned configured test identity.")
        profile = self.config.get("profiles", {}).get(profile_name)
        if profile_name != "none" or isinstance(profile, dict):
            if urllib.parse.urlsplit(url).scheme.lower() != "https":
                raise AuthBrokerError("Configured target headers and profile credentials are sent only over HTTPS.")
            if not isinstance(profile, dict):
                raise AuthBrokerError("Credentials are available only for the task's exact origin.")
            origin_map = profile.get("origins") if isinstance(profile.get("origins"), dict) else None
            if origin_map is not None:
                raw_headers = origin_map.get(origin)
                if not isinstance(raw_headers, dict):
                    raise AuthBrokerError("Credentials are not available for this target origin.")
                injected = _validated_headers(raw_headers)
            else:
                if origin != profile.get("origin"):
                    raise AuthBrokerError("Credentials are available only for the task's exact origin.")
                injected = _validated_headers(profile.get("headers"))
            injected_names = {name.lower() for name in injected}
            headers = {name: value for name, value in headers.items() if name.lower() not in injected_names}
            headers.update(injected)
        if body_value is not None and not isinstance(body_value, str):
            raise AuthBrokerError("The request body must be text.")
        if body is not None and len(body) > MAX_BODY_CHARS:
            self._log(
                method=method,
                url=url,
                host=host,
                status=413,
                allowed=False,
                reason="request body exceeds the broker transport safety limit",
                details=request_details,
            )
            raise AuthBrokerError("The request body exceeds the broker limit.")
        headers["X-Kritt-Testing"] = "open-kritt"

        max_requests = self.config.get("max_requests")
        if max_requests is not None:
            with self.budget_lock:
                if type(self).request_count >= max_requests:
                    self._log(
                        method=method,
                        url=url,
                        host=host,
                        status=429,
                        allowed=False,
                        reason="agent request budget reached",
                        details=request_details,
                    )
                    raise AuthBrokerError("The agent request budget is exhausted for this turn.")
                type(self).request_count += 1

        try:
            result = _fetch_through_scope_proxy(
                url=url,
                method=method,
                headers=headers,
                body=body,
                proxy_url=self.proxy_url,
                profiles=self.config.get("profiles", {}),
            )
        except AuthBrokerError:
            self._log(
                method=method,
                url=url,
                host=host,
                status=502,
                allowed=False,
                reason="scoped request failed",
                details=request_details,
            )
            raise
        request_details["response_bytes"] = int(result.get("response_bytes") or 0)
        request_details["response_truncated"] = bool(result.get("truncated"))
        self._log(
            method=method,
            url=url,
            host=host,
            status=int(result.get("status") or 0),
            allowed=True,
            reason=f"{profile_name} profile" if profile_name != "none" else "unauthenticated request",
            details=request_details,
        )
        return result

    def do_GET(self) -> None:  # noqa: N802
        self._respond(405, {"error": "POST /request is required"})

    def do_OPTIONS(self) -> None:  # noqa: N802
        # No CORS headers: pages loaded from targets cannot call the broker.
        self._respond(405, {"error": "POST /request is required"})


class AuthBrokerServer:
    """Short-lived HTTP broker bound inside one isolated scan-runner network."""

    def __init__(
        self,
        *,
        policy: dict[str, Any],
        secret_file: str | Path,
        proxy_port: int,
        log_path: str | Path | None,
        bind_host: str = "0.0.0.0",
        port: int = AUTH_BROKER_PORT,
    ) -> None:
        config = _load_config(secret_file)
        handler = type(
            "ConfiguredAuthBrokerHandler",
            (_BrokerHandler,),
            {
                "policy": policy,
                "config": config,
                "proxy_url": f"http://127.0.0.1:{int(proxy_port)}",
                "log_path": Path(log_path) if log_path else None,
                "log_lock": threading.Lock(),
                "budget_lock": threading.Lock(),
                "request_count": 0,
            },
        )
        self.server = ThreadingHTTPServer((bind_host, port), handler)
        self.server.daemon_threads = True
        self.thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    def start(self) -> AuthBrokerServer:
        self.thread = threading.Thread(target=self.server.serve_forever, name="auth-request-broker", daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)
