"""Browser-backed target mapping and constrained form authentication."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
import time
from collections import deque
from collections.abc import Callable
from email import policy as email_policy
from email.parser import BytesParser
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .model_failover import CyberSafetyBlocked
from .web_discovery import fingerprint_page, merge_profiles
from .web_mailbox import generate_totp, load_mailbox, retrieve_auth_value
from .web_scope import decide, host_from_url, scope_state

AUTH_URL_RE = re.compile(
    r"oauth|authoriz|saml|sso|login|signin|sign[-_ ]?up|register|create[-_ ]?account|"
    r"identity|openid|verify|magic|callback|token|adfs|wsfed",
    re.I,
)
ACCOUNT_ROUTE_RE = re.compile(
    r"(?:^|/)(?:dashboard|account|profile|settings|billing|wallet|orders|subscriptions|preferences|security)(?:/|$)",
    re.I,
)
ACCOUNT_LINK_RE = re.compile(
    r"\b(?:dashboard|my account|account settings|profile|settings|billing|wallet|orders|subscriptions|security settings)\b",
    re.I,
)
BROWSER_WORKFLOW_ROUTE_RE = re.compile(
    r"(?:^|/)(?:app|spa|portal|workspace|console|exchange|trade|markets|checkout|transfer)(?:/|$)", re.I
)
BROWSER_WORKFLOW_LINK_RE = re.compile(
    r"\b(?:app|spa|portal|workspace|console|exchange|trade|markets|checkout|transfer)\b", re.I
)
SIGNUP_URL_RE = re.compile(r"sign[-_ ]?up|register|create[-_ ]?account", re.I)
ACCOUNT_NOT_FOUND_RE = re.compile(
    r"account (?:was )?not found|no account (?:was )?found|user (?:was )?not found|"
    r"email (?:is )?not registered|account does not exist|account doesn.t exist|"
    r"no user (?:exists|found)|please sign up to continue",
    re.I,
)
ACCOUNT_EXISTS_RE = re.compile(
    r"email (?:already )?(?:exists|registered|in use)|account already exists|already registered|"
    r"user already exists|already have an account|this email is taken|email is already in use",
    re.I,
)
AUTH_QUERY_KEYS = {
    "response_type",
    "client_id",
    "redirect_uri",
    "code",
    "state",
    "samlrequest",
    "samlresponse",
    "relaystate",
    "nonce",
}
SAFE_PARAMETER_NAME_RE = re.compile(r"^[A-Za-z_$@][A-Za-z0-9_.$@:\[\]-]{0,99}$")


def browser_action_schema() -> dict[str, Any]:
    """Strict output shape used for untrusted, secret-free page summaries."""

    return {
        "type": "object",
        "properties": {
            "_kritt_extractor_helper": {"type": "boolean", "const": True},
            "action": {"type": "string", "enum": ["submit", "wait", "complete", "pause"]},
            "submit_text": {"type": "string", "maxLength": 80},
            "reason": {"type": "string", "maxLength": 200},
        },
        "required": ["_kritt_extractor_helper", "action", "submit_text", "reason"],
        "additionalProperties": False,
    }


def _safe_endpoint(url: str) -> str:
    parts = urlsplit(url)
    query = urlencode([(key, "") for key, _value in parse_qsl(parts.query, keep_blank_values=True)])
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path or "/", query, ""))


def _safe_parameter_names(values: Any) -> list[str]:
    """Keep schema-like field names only; never retain submitted values."""

    names: list[str] = []
    for value in values if isinstance(values, (list, tuple, set)) else []:
        name = str(value or "").strip()
        if SAFE_PARAMETER_NAME_RE.fullmatch(name) and name not in names:
            names.append(name)
    return names


def _json_field_names(value: Any) -> list[str]:
    names: list[str] = []
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            names.extend(_safe_parameter_names(list(current.keys())))
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return list(dict.fromkeys(names))


def _request_body_parameter_names(request) -> list[str]:
    """Extract bounded field names from a browser request without retaining values."""

    try:
        body = request.post_data
        headers = request.headers
    except Exception:
        return []
    if not isinstance(body, str) or not body:
        return []
    content_type = str(headers.get("content-type") or headers.get("Content-Type") or "").lower()
    if "json" in content_type:
        try:
            return _json_field_names(json.loads(body))
        except (json.JSONDecodeError, TypeError, ValueError):
            return []
    if "application/x-www-form-urlencoded" in content_type:
        return _safe_parameter_names([name for name, _value in parse_qsl(body, keep_blank_values=True)])
    if "multipart/form-data" in content_type:
        try:
            message = BytesParser(policy=email_policy.default).parsebytes(
                f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n{body}".encode()
            )
            names = []
            for part in message.iter_parts():
                disposition = part.get("Content-Disposition")
                name = disposition.params.get("name") if disposition else None
                names.extend(_safe_parameter_names([name]))
            return list(dict.fromkeys(names))
        except (AttributeError, TypeError, ValueError):
            return []
    if "application/graphql" in content_type:
        match = re.search(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)", body)
        return _safe_parameter_names([f"graphql_operation_{match.group(1)}"] if match else [])
    return []


def _is_auth_url(url: str) -> bool:
    """Recognize common identity-provider routes without trusting arbitrary redirects."""

    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if AUTH_URL_RE.search(parts.path):
        return True
    return any(key.lower() in AUTH_QUERY_KEYS for key, _value in parse_qsl(parts.query, keep_blank_values=True))


def _is_account_route(url: str, link_text: str = "") -> bool:
    """Select a small set of account-like paths to validate configured sessions."""

    try:
        path = urlsplit(url).path
    except ValueError:
        return False
    return bool(ACCOUNT_ROUTE_RE.search(path) or ACCOUNT_LINK_RE.search(link_text))


def _is_browser_workflow_route(url: str, link_text: str = "") -> bool:
    """Select explicit app/business entry points without opening every crawled URL."""

    try:
        path = urlsplit(url).path
    except ValueError:
        return False
    return bool(BROWSER_WORKFLOW_ROUTE_RE.search(path) or BROWSER_WORKFLOW_LINK_RE.search(link_text))


def _is_signup_url(url: str) -> bool:
    try:
        return bool(SIGNUP_URL_RE.search(urlsplit(url).path))
    except ValueError:
        return False


def _inputs(page) -> list[dict[str, Any]]:
    try:
        return page.locator("input:visible, textarea:visible, select:visible").evaluate_all(
            "els => els.map((el, i) => ({index:i,type:(el.getAttribute('type') || el.tagName).toLowerCase(),name:el.getAttribute('name') || '',id:el.id || '',autocomplete:el.getAttribute('autocomplete') || '',placeholder:el.getAttribute('placeholder') || '',aria:el.getAttribute('aria-label') || '',required:!!el.required || el.getAttribute('aria-required') === 'true',label:(el.labels && el.labels.length ? Array.from(el.labels).map(x=>x.innerText).join(' ') : '')}))"
        )
    except Exception:
        return []


def _sanitize_text(value: str, limit: int = 8_000) -> str:
    value = str(value or "")[:limit]
    value = re.sub(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", "[redacted-email]", value, flags=re.I)
    value = re.sub(r"\b[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b", "[redacted-token]", value)
    value = re.sub(
        r"https?://[^\s\"'<>]+",
        lambda match: _safe_endpoint(match.group(0)),
        value,
    )
    for candidate in set(re.findall(r"\b[A-Za-z0-9_~+/=-]{24,}\b", value)):
        if any(char.isdigit() for char in candidate) and len(set(candidate)) >= 10:
            value = value.replace(candidate, "[redacted-token]")
    value = re.sub(
        r"(?i)\b(authorization\s*[:=]\s*)?(bearer|basic)\s+[A-Za-z0-9._~+/=-]+",
        lambda match: f"{match.group(1) or ''}{match.group(2)} [redacted]",
        value,
    )
    value = re.sub(r"(?i)\b(authorization)\s*[:=]\s*[^\s,;]+", r"\1: [redacted]", value)
    value = re.sub(
        r"(?i)\b(password|passcode|one[- ]time code|verification code|security code|token|secret|api key)\s*[:=]\s*[^\s,;]+",
        r"\1=[redacted]",
        value,
    )
    return re.sub(r"\b\d{6,8}\b", "[redacted-code]", value)


def _visible_text(page) -> str:
    try:
        return _sanitize_text(page.locator("body").inner_text(timeout=2_000))
    except Exception:
        return ""


def _wait_for_mailbox_prompt(page) -> None:
    """Wait for a submitted magic-link/email-code action to finish updating the page."""

    try:
        page.wait_for_function(
            "() => /check your email|email has been sent|we sent|check your inbox|magic link sent|link sent/i.test("
            "document.body?.innerText || '')",
            timeout=5_000,
        )
        return
    except Exception:
        pass
    try:
        page.wait_for_load_state("domcontentloaded", timeout=5_000)
    except Exception:
        pass


def _snapshot(page) -> dict[str, Any]:
    fields = _inputs(page)
    for field in fields:
        for key, value in list(field.items()):
            if isinstance(value, str):
                field[key] = _sanitize_text(value, 500)
    return {
        "url": _safe_endpoint(str(page.url))[:2_000],
        "title": _sanitize_text(str(page.title()), 300),
        "text": _visible_text(page),
        "inputs": fields,
        "buttons": [_sanitize_text(label, 200) for label in _button_labels(page)],
    }


def _button_labels(page) -> list[str]:
    try:
        return page.locator("button:visible, input[type=submit]:visible, [role=button]:visible").evaluate_all(
            "els => els.map(el => (el.innerText || el.getAttribute('aria-label') || el.value || '').trim()).filter(Boolean)"
        )
    except Exception:
        return []


def _candidate_input(page, names: tuple[str, ...]):
    fields = _inputs(page)
    for field in fields:
        probe = " ".join(
            str(field.get(key) or "") for key in ("type", "name", "id", "autocomplete", "placeholder", "aria", "label")
        ).lower()
        if any(name in probe for name in names):
            try:
                return page.locator("input:visible, textarea:visible, select:visible").nth(int(field["index"]))
            except Exception:
                continue
    return None


def _password_input(page):
    try:
        locator = page.locator('input[type="password"]:visible').first
        return locator if locator.count() else None
    except Exception:
        return None


def _otp_input(page):
    return _candidate_input(page, ("one-time-code", "otp", "verification", "authenticator", "security code", "token"))


def _submit(page, label: str = "") -> bool:
    try:
        buttons = page.locator("button:visible, input[type=submit]:visible, [role=button]:visible")
        if label:
            for index in range(buttons.count()):
                button = buttons.nth(index)
                text = str(
                    button.inner_text(timeout=500)
                    or button.get_attribute("aria-label")
                    or button.get_attribute("value")
                    or ""
                ).strip()
                if label.casefold() in text.casefold():
                    button.click(timeout=2_000)
                    return True
        for index in range(buttons.count()):
            button = buttons.nth(index)
            text = (
                str(
                    button.inner_text(timeout=500)
                    or button.get_attribute("aria-label")
                    or button.get_attribute("value")
                    or ""
                )
                .strip()
                .lower()
            )
            if any(
                word in text
                for word in (
                    "sign in",
                    "log in",
                    "continue",
                    "verify",
                    "next",
                    "submit",
                    "authenticate",
                    "send link",
                    "magic link",
                    "email link",
                    "send code",
                    "email code",
                )
            ):
                button.click(timeout=2_000)
                return True
        password = _password_input(page)
        if password:
            password.press("Enter", timeout=2_000)
            return True
        return False
    except Exception:
        return False


def _safe_login_button(buttons: list[str], page_text: str) -> str | None:
    """Pick a plainly labelled login control when the model is unavailable."""

    if _auth_interaction_block(page_text):
        return None
    safe_labels = {"sign in", "sign-in", "log in", "log-in", "continue", "next", "verify", "submit"}
    matches = [str(button).strip() for button in buttons if str(button).strip().casefold() in safe_labels]
    if len(matches) == 1:
        return matches[0]
    for preferred in ("sign in", "sign-in", "log in", "log-in", "continue", "next", "verify", "submit"):
        match = next((button for button in matches if button.casefold() == preferred), None)
        if match:
            return match
    return None


def _safe_signup_button(buttons: list[str]) -> str | None:
    """Choose only an explicit account-creation control after operator opt-in."""

    safe_labels = {
        "create account",
        "create your account",
        "register",
        "register now",
        "sign up",
        "sign-up",
        "create account and continue",
        "create your account and continue",
    }
    return next(
        (str(button).strip() for button in buttons if str(button).strip().casefold() in safe_labels),
        None,
    )


def _fill_signup_identity(page, credentials: dict[str, Any]) -> str | None:
    """Fill only configured signup identity fields and reject unknown required fields."""

    email = str(credentials.get("email") or credentials.get("username") or "").strip()
    username = str(credentials.get("username") or "").strip()
    password_value = str(credentials.get("password") or "")
    if not email or not password_value:
        return "signup_identity_incomplete"

    email_field = _candidate_input(page, ("email",))
    username_field = _candidate_input(page, ("username", "user name", "handle"))
    if email_field:
        try:
            email_field.fill(email)
        except Exception:
            return "signup_email_field_unavailable"
    elif username_field and "@" in email:
        try:
            username_field.fill(email)
        except Exception:
            return "signup_identifier_field_unavailable"
    if username and username != email and username_field:
        try:
            username_field.fill(username)
        except Exception:
            return "signup_username_field_unavailable"

    try:
        password_fields = page.locator('input[type="password"]:visible')
        password_count = password_fields.count()
    except Exception:
        password_count = 0
        password_fields = None
    if not password_count or password_count > 2:
        return "signup_password_fields_unrecognized"
    try:
        for index in range(password_count):
            password_fields.nth(index).fill(password_value)
    except Exception:
        return "signup_password_field_unavailable"

    configured_identity_fields = {"email", "username", "user name", "handle", "password", "confirm password"}
    for item in _inputs(page):
        if not item.get("required"):
            continue
        if item.get("type") == "checkbox":
            return "signup_consent_requires_operator"
        probe = " ".join(
            str(item.get(key) or "") for key in ("type", "name", "id", "autocomplete", "placeholder", "aria", "label")
        ).lower()
        probe = re.sub(r"[_-]+", " ", probe)
        if not any(token in probe for token in configured_identity_fields):
            return "signup_additional_fields_required"
    return None


def _retrieve_signup_mailbox_value(profile, data_dir, page, after, cancel_check=None):
    mailbox = (profile or {}).get("mailbox")
    if not mailbox or not mailbox.get("secret_ref"):
        return None, "signup_verification_inbox_required"
    if mailbox.get("status") != "ready":
        return None, "signup_verification_inbox_unavailable"
    try:
        mailbox_secret = load_mailbox(data_dir or "", str(mailbox["secret_ref"]))
        auth_value = None
        for poll_index in range(10):
            if cancel_check and cancel_check():
                return None, "scan_cancelled"
            auth_value = retrieve_auth_value(
                mailbox_secret,
                after=after,
                address=str(mailbox.get("address") or ""),
            )
            if auth_value:
                break
            if poll_index < 9:
                page.wait_for_timeout(2_000)
        return auth_value, None if auth_value else "signup_verification_email_not_received"
    except Exception as exc:
        return None, f"signup_verification_inbox_error:{type(exc).__name__}"


def _mark_signup_completed(profile: dict[str, Any] | None, data_dir: str | Path | None) -> bool:
    """Persist successful one-time signup for a shared saved identity."""

    credentials = (profile or {}).get("credentials")
    if not isinstance(credentials, dict):
        return False
    credentials["signup_completed"] = True
    if not data_dir or not credentials.get("shared_identity"):
        return False
    secret_ref = str(credentials.get("secret_ref") or "")
    if not secret_ref or Path(secret_ref).name != secret_ref or secret_ref.startswith("."):
        return False
    identity_path = Path(data_dir) / "web-identities" / secret_ref
    try:
        identity = json.loads(identity_path.read_text(encoding="utf-8"))
        if not isinstance(identity, dict):
            return False
        identity["signup_completed"] = True
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=identity_path.parent,
            prefix=f".{identity_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            json.dump(identity, handle, ensure_ascii=False, sort_keys=True)
            handle.write("\n")
            temporary_path = Path(handle.name)
        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, identity_path)
        os.chmod(identity_path, 0o600)
        return True
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return False


def _safe_cookie_rejection_button(buttons: list[str]) -> str | None:
    """Dismiss a routine cookie banner only when rejection is explicit."""

    preferred = (
        "reject optional cookies",
        "reject non-essential cookies",
        "reject nonessential cookies",
        "reject all",
        "decline all",
        "only necessary",
        "necessary only",
        "essential only",
        "continue without accepting",
        "do not allow",
    )
    normalized = {str(button).strip().casefold(): str(button).strip() for button in buttons if str(button).strip()}
    for label in preferred:
        if label in normalized:
            return normalized[label]
    return None


def _record_workflow_transition(
    transitions: list[dict[str, Any]],
    seen: set[tuple[str, str, str, str, str]],
    *,
    source_url: str,
    destination_url: str,
    method: str,
    kind: str,
    profile_label: str,
    role: str | None,
    hosts: set[str],
    policy: dict[str, Any],
) -> None:
    source_host = host_from_url(source_url)
    destination_host = host_from_url(destination_url)
    verb = str(method or "GET").upper()
    if (
        source_host not in hosts
        or destination_host not in hosts
        or scope_state(policy, source_host) != "attackable"
        or scope_state(policy, destination_host) != "attackable"
        or not decide(policy, url=source_url, method="GET").allowed
        or not decide(policy, url=destination_url, method=verb).allowed
    ):
        return
    safe_source = _safe_endpoint(source_url)
    safe_destination = _safe_endpoint(destination_url)
    if safe_source == safe_destination:
        return
    key = (safe_source, safe_destination, verb, kind, profile_label)
    if key in seen:
        return
    seen.add(key)
    transitions.append(
        {
            "from_url": safe_source,
            "to_url": safe_destination,
            "method": verb,
            "kind": kind,
            "auth_profile": "none" if profile_label == "anonymous" else profile_label,
            "role": role,
        }
    )


def _safe_magic_link_button(buttons: list[str]) -> str | None:
    """Select an explicit email-code or magic-link action, never a generic CTA."""

    for raw in buttons:
        label = str(raw).strip()
        if re.fullmatch(
            r"(?:send (?:me )?(?:a )?(?:magic )?(?:link|code)|email (?:me )?(?:a )?(?:magic )?(?:link|code)|"
            r"get (?:a )?(?:magic )?(?:link|code))",
            label,
            re.I,
        ):
            return label
    return None


def _auth_interaction_block(page_text: str) -> str | None:
    """Classify only visible, affirmative human gates as human-action blockers."""

    if re.search(
        r"\b(captcha|recaptcha|hcaptcha|turnstile)\b|"
        r"\b(?:verify|prove)\s+(?:that\s+)?you\s+are\s+human\b|"
        r"\bhuman\s+verification\b|\bunusual\s+traffic\s+detected\b",
        page_text,
        re.I,
    ):
        return "human_verification_required"
    if re.search(
        r"\bgrant access\b|\bgrant permission\b|"
        r"\bapprove (?:this|the) (?:application|sign[ -]?in|login)\b|"
        r"\bauthorize (?:this|the) (?:application|app)\b",
        page_text,
        re.I,
    ):
        return "human_approval_required"
    return None


def _auth_complete(page, previous_url: str, has_auth_step: bool) -> bool:
    if _password_input(page) or _otp_input(page):
        return False
    current = str(page.url).lower()
    title_text = (str(page.title()) + " " + _visible_text(page)).lower()
    strong_positive = any(token in title_text for token in ("log out", "logout", "sign out", "signout"))
    page_identity = any(token in title_text for token in ("dashboard", "my account", "profile"))
    moved = current != previous_url.lower() and not any(
        token in current for token in ("login", "signin", "sign-in", "authorize", "saml")
    )
    try:
        cookies = page.context.cookies()
    except Exception:
        cookies = []
    # Public landing pages often contain links labelled "Dashboard", "Profile",
    # or "My account". Those labels are weak evidence until we have actually
    # submitted an identity step or followed a configured magic link.
    return bool(has_auth_step and (strong_positive or moved and (page_identity or cookies)))


def _response_requires_auth(response) -> bool:
    try:
        status = int(response.status)
    except (TypeError, ValueError, AttributeError):
        return False
    if status in {401, 403}:
        return True
    if 300 <= status < 400:
        try:
            return bool(
                re.search(r"login|signin|sign-in|authorize|saml|sso", response.headers.get("location", ""), re.I)
            )
        except Exception:
            return False
    return False


def _filter_storage_state(state: dict[str, Any], hosts: set[str]) -> dict[str, Any]:
    """Keep only browser state that can be sent to an explicitly attackable host."""

    allowed_hosts = {str(host).lower().rstrip(".") for host in hosts}
    cookies = []
    raw_cookies = state.get("cookies")
    cookie_rows = raw_cookies if isinstance(raw_cookies, list) else []
    for cookie in cookie_rows:
        if not isinstance(cookie, dict):
            continue
        domain = str(cookie.get("domain") or "").lstrip(".").lower().rstrip(".")
        if domain and any(host == domain or host.endswith("." + domain) for host in allowed_hosts):
            cookies.append(cookie)
    raw_origins = state.get("origins")
    origin_rows = raw_origins if isinstance(raw_origins, list) else []
    origins = [
        origin
        for origin in origin_rows
        if isinstance(origin, dict) and host_from_url(str(origin.get("origin") or "")) in allowed_hosts
    ]
    return {"cookies": cookies, "origins": origins}


def _load_storage_state(path: Path, hosts: set[str]) -> dict[str, Any] | None:
    """Load session state privately and restrict it to this host's cookies."""

    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        if os.name != "nt" and mode & 0o077:
            return None
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return _filter_storage_state(state, hosts) if isinstance(state, dict) else None


def _write_private_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        path.parent.chmod(stat.S_IRWXU)
    except OSError:
        pass
    file_descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True)
        try:
            temporary.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        os.replace(temporary, path)
        try:
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def _save_storage_state(context, path: Path, hosts: set[str]) -> None:
    _write_private_json(path, _filter_storage_state(context.storage_state(), hosts))


def _save_session_headers(data_dir: str | Path, scan_id: int, label: str, headers: dict[str, dict[str, str]]) -> None:
    if not headers:
        return
    safe_label = re.sub(r"[^A-Za-z0-9_.-]", "_", label)[:80]
    base = Path(data_dir) / "auth-profiles" / str(scan_id)
    for host, host_headers in headers.items():
        safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", str(host))[:120]
        path = base / f".{safe_label}.{safe_host}.session-headers.json"
        _write_private_json(path, {host: host_headers})


def _target_cookies(context, hosts: set[str]) -> str:
    try:
        cookies = context.cookies()
    except Exception:
        return ""
    values = []
    for cookie in cookies:
        domain = str(cookie.get("domain") or "").lstrip(".").lower()
        if cookie.get("name") and any(host == domain or host.endswith("." + domain) for host in hosts):
            values.append(f"{cookie['name']}={cookie.get('value', '')}")
    return "; ".join(values)


def _seed_profile_cookies(context, headers: dict[str, str], urls: list[str], hosts: set[str]) -> None:
    cookie_header = next((value for key, value in headers.items() if key.lower() == "cookie"), "")
    if not cookie_header:
        return
    parsed = SimpleCookie()
    try:
        parsed.load(cookie_header)
    except Exception:
        return
    if not parsed:
        return
    schemes = {host_from_url(url): urlsplit(url).scheme.lower() for url in urls if host_from_url(url) in hosts}
    cookies = [
        {
            "name": morsel.key,
            "value": morsel.value,
            "domain": host,
            "path": "/",
            "secure": schemes.get(host) == "https",
        }
        for host in sorted(hosts)
        for morsel in parsed.values()
        if host
    ]
    if cookies:
        context.add_cookies(cookies)


def _navigate_auth(
    page,
    url: str,
    hosts: set[str],
    policy: dict[str, Any],
    allow_auth_origin: Callable[[str], bool] | None,
    auth_origins: set[str],
    target_headers: dict[str, str] | None = None,
    target_headers_by_host: dict[str, dict[str, str]] | None = None,
):
    """Install a browser guard that only extends scope for auth navigation redirects."""

    def guard(route):
        request = route.request
        host = host_from_url(request.url)
        state = scope_state(policy, host)
        decision = decide(policy, url=request.url, method=request.method)
        if decision.allowed and (host in hosts or state in {"visit_only", "auth_only"}):
            if (
                host in hosts
                and scope_state(policy, host) == "attackable"
                and urlsplit(request.url).scheme.lower() == "https"
            ):
                extra_headers = dict((target_headers_by_host or {}).get(host) or {})
                for pattern, pattern_headers in (target_headers_by_host or {}).items():
                    if pattern.startswith("*.") and host != pattern[2:] and host.endswith(f".{pattern[2:]}"):
                        extra_headers.update(pattern_headers or {})
                extra_headers.update(target_headers or {})
                if extra_headers:
                    headers = dict(request.headers)
                    headers.update(extra_headers)
                    return route.continue_(headers=headers)
            return route.continue_()
        # Operator protections and method restrictions are authoritative even
        # during authentication. In particular, an auth redirect cannot turn
        # a protected target path or an unsafe IdP method into an exception.
        if decision.reason == "URL is auth-only/protected" or request.method.upper() not in {
            "GET",
            "HEAD",
            "OPTIONS",
            "POST",
        }:
            return route.abort("blockedbyclient")
        previous = request.redirected_from
        previous_host = host_from_url(previous.url) if previous else ""
        current_page_host = host_from_url(page.url)
        auth_navigation = bool(
            request.is_navigation_request()
            and _is_auth_url(request.url)
            and (
                previous_host in hosts
                or scope_state(policy, previous_host) == "auth_only"
                or current_page_host in hosts
            )
        )
        if auth_navigation and allow_auth_origin and allow_auth_origin(host):
            auth_origins.add(host)
            return route.continue_()
        return route.abort("blockedbyclient")

    page.route("**/*", guard)


def _open_page(page, url: str) -> Any:
    try:
        return page.goto(url, wait_until="domcontentloaded", timeout=20_000)
    except Exception:
        return None


def _collect_page(
    page,
    response,
    hosts: set[str],
    profiles: list[dict[str, Any]],
    endpoint_seen: set[tuple[str, str, str]],
    endpoint_params: dict[tuple[str, str, str], set[str]],
    endpoint_body_params: dict[tuple[str, str, str], set[str]],
    profile_label: str,
    role: str | None,
    policy: dict[str, Any],
    transitions: list[dict[str, Any]],
    transition_seen: set[tuple[str, str, str, str, str]],
) -> None:
    url = str(page.url)
    host = host_from_url(url)
    if host not in hosts:
        return
    try:
        response_url = str(response.url) if response else ""
        same_target_response = response is not None and host_from_url(response_url) == host
        headers = response.all_headers() if same_target_response else {}
        status = response.status if same_target_response else None
    except Exception:
        headers, status = {}, None
    try:
        html = page.content()[:1_000_000]
    except Exception:
        html = ""
    profiles.append(fingerprint_page(url=url, status=status, headers=headers, html=html))
    key = ("GET", _safe_endpoint(url), profile_label)
    if key not in endpoint_seen:
        endpoint_seen.add(key)
    endpoint_params.setdefault(key, set()).update(
        _safe_parameter_names([name for name, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True)])
    )
    try:
        rows = page.locator("a[href]").evaluate_all("els => els.map(el => el.href).filter(Boolean)")
    except Exception:
        rows = []
    for link in rows:
        if host_from_url(link) not in hosts:
            continue
        _record_workflow_transition(
            transitions,
            transition_seen,
            source_url=url,
            destination_url=str(link),
            method="GET",
            kind="linked_route",
            profile_label=profile_label,
            role=role,
            hosts=hosts,
            policy=policy,
        )
        key = ("GET", _safe_endpoint(str(link)), profile_label)
        if key not in endpoint_seen:
            endpoint_seen.add(key)
        endpoint_params.setdefault(key, set()).update(
            _safe_parameter_names(
                [name for name, _value in parse_qsl(urlsplit(str(link)).query, keep_blank_values=True)]
            )
        )
    try:
        forms = page.locator("form").evaluate_all(
            "forms => forms.map(form => ({action:form.action || location.href, method:(form.method || 'GET').toUpperCase(), names:Array.from(form.querySelectorAll('input[name],select[name],textarea[name]')).map(x=>x.name).filter(Boolean)}))"
        )
    except Exception:
        forms = []
    for form in forms:
        action = str(form.get("action") or url)
        method = str(form.get("method") or "GET").upper()
        if host_from_url(action) not in hosts:
            continue
        _record_workflow_transition(
            transitions,
            transition_seen,
            source_url=url,
            destination_url=action,
            method=method,
            kind="form_action",
            profile_label=profile_label,
            role=role,
            hosts=hosts,
            policy=policy,
        )
        key = (method if method in {"GET", "POST"} else "GET", _safe_endpoint(action), profile_label)
        if key not in endpoint_seen:
            endpoint_seen.add(key)
        names = set(_safe_parameter_names(form.get("names") or []))
        endpoint_params.setdefault(key, set()).update(names)
        if method not in {"GET", "HEAD", "OPTIONS"}:
            endpoint_body_params.setdefault(key, set()).update(names)
        endpoint_params[key].update(
            _safe_parameter_names([name for name, _value in parse_qsl(urlsplit(action).query, keep_blank_values=True)])
        )


def discover_in_browser(
    *,
    start_urls: list[str],
    hosts: list[str],
    auth_hosts: list[str] | None = None,
    policy: dict[str, Any],
    profiles: list[dict[str, Any]] | None = None,
    proxy_url: str | None = None,
    data_dir: str | Path | None = None,
    scan_id: int | None = None,
    allow_auth_origin: Callable[[str], bool] | None = None,
    action_decider: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
    max_pages: int | None = None,
    target_headers_by_host: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Render seed pages and follow auth flows without duplicating the route crawler."""

    profiles = profiles or []
    invalid_profiles = [item for item in profiles if item.get("status") != "ready"]
    invalid_auth_results = [
        {
            "label": str(item.get("label") or "profile"),
            "role": item.get("role"),
            "status": "invalid_profile",
            "reason": str(item.get("error") or "profile secret is unavailable"),
            "pages_mapped": 0,
        }
        for item in invalid_profiles
    ]
    invalid_profile_gaps = [f"auth:{row['label']}:invalid_profile" for row in invalid_auth_results]
    result: dict[str, Any] = {
        "endpoints": [],
        "target_profile": {},
        "auth_headers": {},
        "auth_results": [],
        "errors": [],
        "auth_origins": [],
    }

    def cancelled() -> bool:
        return bool(cancel_check and cancel_check())
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        result["target_profile"] = {
            "technologies": [],
            "auth_flows": [],
            "workflow_hints": ["general_web"],
            "pages_checked": [],
            "auth_results": invalid_auth_results,
            "coverage_gaps": ["browser_unavailable", *invalid_profile_gaps],
        }
        result["auth_results"] = invalid_auth_results
        return result

    browser_executable = (
        os.getenv("OPEN_KRITT_CHROMIUM_PATH") or shutil.which("chromium") or shutil.which("chromium-browser")
    )
    proxy_config = {"server": proxy_url} if proxy_url else None
    page_profiles: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = []
    endpoint_seen: set[tuple[str, str, str]] = set()
    endpoint_params: dict[tuple[str, str, str], set[str]] = {}
    endpoint_body_params: dict[tuple[str, str, str], set[str]] = {}
    workflow_transitions: list[dict[str, Any]] = []
    workflow_transition_seen: set[tuple[str, str, str, str, str]] = set()
    auth_origins: set[str] = set()
    auth_results: list[dict[str, Any]] = list(invalid_auth_results)
    gaps: list[str] = list(invalid_profile_gaps)
    authentication_required_urls: set[str] = set()
    original_hosts = {str(host).lower() for host in hosts}
    auth_candidate_hosts = (
        {str(host).lower() for host in auth_hosts if str(host).strip()}
        if auth_hosts is not None
        else set(original_hosts)
    )

    try:
        with sync_playwright() as playwright:
            launch_options: dict[str, Any] = {"headless": True}
            if browser_executable:
                launch_options["executable_path"] = browser_executable
            if proxy_config:
                launch_options["proxy"] = proxy_config
            browser = playwright.chromium.launch(**launch_options)
            try:
                ready_profiles = [item for item in (profiles or []) if item.get("status") == "ready"]
                contexts: list[tuple[str, Any, dict[str, Any] | None, set[str], list[str]]] = []
                for context_host in sorted(original_hosts):
                    context_hosts = {context_host}
                    context_start_urls = [url for url in start_urls if host_from_url(url) == context_host]
                    if not context_start_urls:
                        continue
                    contexts.append(("anonymous", browser.new_context(), None, context_hosts, context_start_urls))
                    for profile in ready_profiles:
                        if context_host not in auth_candidate_hosts:
                            continue
                        label = str(profile.get("label") or "profile")
                        # Each host gets an isolated session so credentials and cookies
                        # from one target cannot be treated as authentication for another.
                        context_options: dict[str, Any] = {}
                        if data_dir and scan_id is not None:
                            safe_label = re.sub(r"[^A-Za-z0-9_.-]", "_", label)[:80]
                            safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", context_host)[:120]
                            session_path = (
                                Path(data_dir)
                                / "auth-profiles"
                                / str(scan_id)
                                / f".{safe_label}.{safe_host}.session.json"
                            )
                            if not session_path.exists():
                                legacy_session_path = (
                                    Path(data_dir) / "auth-profiles" / str(scan_id) / f".{safe_label}.session.json"
                                )
                                if legacy_session_path.exists():
                                    session_path = legacy_session_path
                            if session_path.exists():
                                state = _load_storage_state(session_path, context_hosts)
                                if state is not None:
                                    context_options["storage_state"] = state
                        context = browser.new_context(**context_options)
                        profile_headers = profile.get("headers") or {}
                        _seed_profile_cookies(context, profile_headers, context_start_urls, context_hosts)
                        contexts.append((label, context, profile, context_hosts, context_start_urls))

                for label, context, profile, context_hosts, context_start_urls in contexts:
                    should_login = bool(profile and profile.get("kind") == "form")
                    page = context.new_page()
                    role = str(profile.get("role") or "") if profile else None
                    _navigate_auth(
                        page,
                        context_start_urls[0] if context_start_urls else "",
                        context_hosts,
                        policy,
                        allow_auth_origin,
                        auth_origins,
                        target_headers={
                            key: value
                            for key, value in (profile.get("headers") or {}).items()
                            if key.lower() != "cookie"
                        }
                        if profile
                        else None,
                        target_headers_by_host=target_headers_by_host,
                    )
                    learned_headers: dict[str, dict[str, str]] = {}

                    def record_request(
                        request,
                        profile_label=label,
                        profile_headers=learned_headers,
                        target_hosts=context_hosts,
                        profile_role=role,
                        source_page=page,
                    ):
                        request_host = host_from_url(request.url)
                        method = str(request.method or "GET").upper()
                        if (
                            request_host not in target_hosts
                            or scope_state(policy, request_host) != "attackable"
                            or not decide(policy, url=request.url, method=method).allowed
                        ):
                            return
                        safe_url = _safe_endpoint(request.url)
                        request_key = (
                            method if method in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"} else "GET",
                            safe_url,
                            "anonymous" if profile_label == "anonymous" else profile_label,
                        )
                        query_names = set(
                            _safe_parameter_names(
                                [
                                    name
                                    for name, _value in parse_qsl(urlsplit(request.url).query, keep_blank_values=True)
                                ]
                            )
                        )
                        body_names = set(_request_body_parameter_names(request))
                        endpoint_params.setdefault(request_key, set()).update(query_names | body_names)
                        endpoint_body_params.setdefault(request_key, set()).update(body_names)
                        current_page_url = str(source_page.url)
                        _record_workflow_transition(
                            workflow_transitions,
                            workflow_transition_seen,
                            source_url=current_page_url,
                            destination_url=request.url,
                            method=method,
                            kind="browser_request",
                            profile_label=profile_label,
                            role=profile_role,
                            hosts=target_hosts,
                            policy=policy,
                        )
                        endpoints.append(
                            {
                                "url": safe_url,
                                "method": method
                                if method in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
                                else "GET",
                                "source": "browser_network",
                                "auth_profile": "none" if profile_label == "anonymous" else profile_label,
                                "params": sorted(query_names | body_names),
                                "body_params": sorted(body_names),
                            }
                        )
                        if profile_label == "anonymous":
                            return
                        try:
                            headers = request.headers
                        except Exception:
                            return
                        auth_headers = {
                            key: value
                            for key, value in headers.items()
                            if key.lower()
                            in {"authorization", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token"}
                        }
                        if auth_headers:
                            profile_headers.setdefault(request_host, {}).update(auth_headers)

                    page.on("request", record_request)
                    latest_navigation_response: dict[str, Any] = {"value": None}
                    auth_signals = {
                        "confirmed": False,
                        "rejected": False,
                        "login_required": False,
                        "response_seen": False,
                    }

                    def record_navigation_response(
                        response,
                        response_slot=latest_navigation_response,
                        profile_label=label,
                        auth_profile=profile,
                        signals=auth_signals,
                        protected_urls=authentication_required_urls,
                        target_hosts=context_hosts,
                    ):
                        try:
                            if response.request.is_navigation_request():
                                response_slot["value"] = response
                            response_host = host_from_url(str(response.url))
                            if response_host not in target_hosts:
                                return
                            url_key = _safe_endpoint(str(response.url))
                            response_status = int(response.status)
                            if profile_label == "anonymous":
                                if _response_requires_auth(response):
                                    protected_urls.add(url_key)
                            elif auth_profile and auth_profile.get("kind") != "form":
                                signals["response_seen"] = True
                                if url_key in protected_urls and 200 <= response_status < 400:
                                    signals["confirmed"] = True
                                elif url_key in protected_urls and _response_requires_auth(response):
                                    signals["rejected"] = True
                        except Exception:
                            pass

                    page.on("response", record_navigation_response)
                    credentials = (profile or {}).get("credentials") or {}
                    signup_candidates = (
                        {url for url in context_start_urls if _is_signup_url(url)} if should_login else set()
                    )
                    signup_url = str(credentials.get("signup_url") or "").strip()
                    login_state = "anonymous" if label == "anonymous" else "configured"
                    if signup_url:
                        if (
                            host_from_url(signup_url) in context_hosts
                            and decide(policy, url=signup_url, method="GET").allowed
                        ):
                            signup_candidates.add(signup_url)
                        else:
                            login_state = "signup_url_out_of_scope"
                    regular_start_urls = (
                        [url for url in context_start_urls if url not in signup_candidates]
                        if should_login
                        else list(context_start_urls)
                    )
                    queue = deque(regular_start_urls)
                    visited: set[str] = set()
                    queued = {_safe_endpoint(url) for url in regular_start_urls}
                    login_url = str(credentials.get("login_url") or "").strip()
                    signup_first = bool(
                        should_login and credentials.get("allow_signup") and not credentials.get("signup_completed")
                    )
                    if signup_first and signup_candidates:
                        signup_seed = signup_url or sorted(signup_candidates)[0]
                        if _safe_endpoint(signup_seed) not in queued:
                            queue.appendleft(signup_seed)
                            queued.add(_safe_endpoint(signup_seed))
                    if login_url:
                        if host_from_url(login_url) in context_hosts:
                            if not signup_first:
                                login_key = _safe_endpoint(login_url)
                                if login_key not in queued:
                                    queue.appendleft(login_url)
                                    queued.add(login_key)
                        else:
                            login_state = "login_url_out_of_scope"
                    if profile and profile.get("headers"):
                        result["auth_headers"][label] = dict(profile["headers"])
                    auth_started = time.time()
                    auth_steps = 0
                    logged_in = False
                    signup_submitted = False
                    signup_attempted = False
                    authenticated_hosts: set[str] = set()
                    auth_snapshots: set[tuple[str, str]] = set()
                    while queue:
                        if cancelled():
                            result["cancelled"] = True
                            break
                        url = queue.popleft()
                        url_key = _safe_endpoint(url)
                        queued.discard(url_key)
                        if url_key in visited or host_from_url(url) not in context_hosts:
                            continue
                        visited.add(url_key)
                        response = _open_page(page, url)
                        if response is not None:
                            latest_navigation_response["value"] = response
                        try:
                            page.wait_for_load_state("networkidle", timeout=2_500)
                        except Exception:
                            pass

                        if profile and profile.get("kind") != "form":
                            status = getattr(response, "status", None)
                            auth_signals["response_seen"] = auth_signals["response_seen"] or isinstance(status, int)
                            if (_password_input(page) or _otp_input(page)) and not _is_auth_url(str(page.url)):
                                auth_signals["login_required"] = True

                        if should_login and not logged_in:
                            while True:
                                if cancelled():
                                    result["cancelled"] = True
                                    break
                                password = _password_input(page)
                                otp = _otp_input(page)
                                snapshot = _snapshot(page)
                                snapshot_key = (str(page.url), json.dumps(snapshot, ensure_ascii=False, sort_keys=True))
                                if snapshot_key in auth_snapshots:
                                    login_state = "login_flow_stalled"
                                    break
                                auth_snapshots.add(snapshot_key)
                                if signup_submitted and ACCOUNT_EXISTS_RE.search(str(snapshot.get("text") or "")):
                                    signup_submitted = False
                                    signup_attempted = True
                                    if credentials.get("password_generated"):
                                        login_state = "signup_account_exists_target_password_unknown"
                                        break
                                    _mark_signup_completed(profile, data_dir)
                                    login_candidate = login_url or next(
                                        (
                                            candidate
                                            for candidate in context_start_urls
                                            if _is_auth_url(candidate) and not _is_signup_url(candidate)
                                        ),
                                        "",
                                    )
                                    if login_candidate and host_from_url(login_candidate) in context_hosts:
                                        login_key = _safe_endpoint(login_candidate)
                                        visited.discard(login_key)
                                        if login_key not in queued:
                                            queue.appendleft(login_candidate)
                                            queued.add(login_key)
                                        login_state = "account_exists_login_pending"
                                    else:
                                        login_state = "signup_account_exists_login_not_found"
                                    break
                                if ACCOUNT_NOT_FOUND_RE.search(str(snapshot.get("text") or "")):
                                    login_state = "account_not_found"
                                    break
                                if signup_submitted and _auth_complete(page, url, has_auth_step=True):
                                    _mark_signup_completed(profile, data_dir)
                                    signup_submitted = False
                                    logged_in = True
                                    authenticated_hosts.add(host_from_url(str(page.url)))
                                    login_state = "authenticated"
                                    break
                                if (
                                    signup_submitted
                                    and not otp
                                    and re.search(
                                        r"check your email|email has been sent|we sent|check your inbox|verify your email|"
                                        r"confirm your email|activation link",
                                        str(snapshot.get("text") or ""),
                                        re.I,
                                    )
                                ):
                                    auth_value, mailbox_error = _retrieve_signup_mailbox_value(
                                        profile, data_dir, page, auth_started, cancel_check=cancel_check
                                    )
                                    if mailbox_error:
                                        login_state = mailbox_error
                                        break
                                    if auth_value and auth_value.get("kind") == "link":
                                        link = str(auth_value.get("value") or "")
                                        link_host = host_from_url(link)
                                        if (
                                            (link_host not in context_hosts and link_host not in auth_origins)
                                            or not decide(policy, url=link, method="GET").allowed
                                            and link_host not in auth_origins
                                        ):
                                            login_state = "signup_verification_link_out_of_scope"
                                            break
                                        page.goto(link, wait_until="domcontentloaded", timeout=15_000)
                                        auth_steps += 1
                                        _mark_signup_completed(profile, data_dir)
                                        signup_submitted = False
                                        if _auth_complete(page, url, has_auth_step=True):
                                            logged_in = True
                                            authenticated_hosts.add(host_from_url(str(page.url)))
                                            login_state = "authenticated"
                                        else:
                                            login_candidate = login_url or next(
                                                (
                                                    candidate
                                                    for candidate in context_start_urls
                                                    if _is_auth_url(candidate) and not _is_signup_url(candidate)
                                                ),
                                                "",
                                            )
                                            if login_candidate and host_from_url(login_candidate) in context_hosts:
                                                login_key = _safe_endpoint(login_candidate)
                                                visited.discard(login_key)
                                                if login_key not in queued:
                                                    queue.appendleft(login_candidate)
                                                    queued.add(login_key)
                                                login_state = "signup_verified_login_pending"
                                            else:
                                                login_state = "signup_verified_login_not_found"
                                        break
                                    if auth_value and auth_value.get("kind") == "code":
                                        login_state = "signup_verification_code_field_not_found"
                                    else:
                                        login_state = "signup_verification_value_not_found"
                                    break
                                current_signup_url = _safe_endpoint(str(page.url))
                                signup_candidate_keys = {_safe_endpoint(candidate) for candidate in signup_candidates}
                                if _is_signup_url(str(page.url)) or current_signup_url in signup_candidate_keys:
                                    if not credentials.get("allow_signup"):
                                        login_state = "signup_requires_opt_in"
                                        break
                                    if credentials.get("signup_completed"):
                                        login_state = "signup_already_completed"
                                        break
                                    if signup_attempted:
                                        login_state = "signup_submission_not_confirmed"
                                        break
                                    if not signup_submitted:
                                        signup_error = _fill_signup_identity(page, credentials)
                                        if signup_error:
                                            login_state = signup_error
                                            break
                                        signup_button = _safe_signup_button(snapshot.get("buttons") or [])
                                        if not signup_button:
                                            login_state = "signup_control_unrecognized"
                                            break
                                        if not _submit(page, signup_button):
                                            login_state = "signup_control_unavailable"
                                            break
                                        signup_submitted = True
                                        signup_attempted = True
                                        auth_steps += 1
                                        try:
                                            page.wait_for_load_state("domcontentloaded", timeout=10_000)
                                        except Exception:
                                            pass
                                        continue
                                    if not otp:
                                        login_state = "signup_submission_not_confirmed"
                                        break
                                consent_button = _safe_cookie_rejection_button(snapshot.get("buttons") or [])
                                if consent_button:
                                    if _submit(page, consent_button):
                                        try:
                                            page.wait_for_load_state("domcontentloaded", timeout=3_000)
                                        except Exception:
                                            pass
                                        continue
                                    login_state = "cookie_rejection_control_unavailable"
                                    break
                                username_field = _candidate_input(
                                    page, ("username", "user name", "email", "login", "identifier")
                                )
                                safe_button = _safe_login_button(snapshot.get("buttons") or [], _visible_text(page))
                                magic_button = _safe_magic_link_button(snapshot.get("buttons") or [])
                                if username_field and credentials.get("username"):
                                    try:
                                        username_field.fill(str(credentials["username"]))
                                    except Exception:
                                        pass
                                if (
                                    username_field
                                    and credentials.get("username")
                                    and not password
                                    and not otp
                                    and magic_button
                                ):
                                    if _submit(page, magic_button):
                                        auth_steps += 1
                                        _wait_for_mailbox_prompt(page)
                                        continue
                                    login_state = "magic_link_control_unavailable"
                                    break
                                auth_url = _is_auth_url(str(page.url))
                                has_auth_controls = bool(
                                    password
                                    or otp
                                    or username_field
                                    or (
                                        safe_button
                                        and (auth_url or re.search(r"sign[ -]?in|log[ -]?in|verify", safe_button, re.I))
                                    )
                                )
                                if not has_auth_controls and not auth_url:
                                    # Public pages still contribute anonymous
                                    # routes. Do not call a model just to operate
                                    # ordinary navigation or cookie UI.
                                    break
                                if (
                                    not password
                                    and not otp
                                    and not re.search(
                                        r"login|sign in|continue|authorize", " ".join(snapshot["buttons"]).lower()
                                    )
                                ):
                                    if _auth_complete(page, url, auth_steps > 0):
                                        logged_in = True
                                        authenticated_hosts.add(host_from_url(url))
                                        login_state = "authenticated"
                                        if signup_submitted:
                                            _mark_signup_completed(profile, data_dir)
                                        break
                                if password and not otp:
                                    username_field = _candidate_input(
                                        page, ("username", "user name", "email", "login", "identifier")
                                    )
                                    if username_field and credentials.get("username"):
                                        try:
                                            username_field.fill(str(credentials["username"]))
                                        except Exception:
                                            pass
                                    if not credentials.get("password"):
                                        login_state = "password_required"
                                        break
                                    try:
                                        password.fill(str(credentials.get("password") or ""))
                                    except Exception:
                                        break
                                    auth_steps += 1
                                    if not _submit(page):
                                        break
                                elif otp:
                                    code = ""
                                    if credentials.get("totp_secret"):
                                        try:
                                            code = generate_totp(str(credentials["totp_secret"]))
                                        except Exception:
                                            login_state = "invalid_totp_secret"
                                    mailbox = (profile or {}).get("mailbox") if label != "anonymous" else None
                                    if not code and mailbox and mailbox.get("secret_ref"):
                                        try:
                                            if mailbox.get("status") != "ready":
                                                raise RuntimeError("mailbox connection is not ready")
                                            mailbox_secret = load_mailbox(data_dir or "", str(mailbox["secret_ref"]))
                                            auth_value = None
                                            for poll_index in range(10):
                                                if cancelled():
                                                    result["cancelled"] = True
                                                    break
                                                auth_value = retrieve_auth_value(
                                                    mailbox_secret,
                                                    after=auth_started,
                                                    address=str(mailbox.get("address") or ""),
                                                )
                                                if auth_value:
                                                    break
                                                if poll_index < 9:
                                                    page.wait_for_timeout(2_000)
                                            if auth_value and auth_value.get("kind") == "code":
                                                code = str(auth_value["value"])
                                            elif auth_value and auth_value.get("kind") == "link":
                                                link_host = host_from_url(str(auth_value["value"]))
                                                if link_host not in context_hosts and link_host not in auth_origins:
                                                    login_state = "mailbox_link_out_of_scope"
                                                    break
                                                page.goto(
                                                    str(auth_value["value"]),
                                                    wait_until="domcontentloaded",
                                                    timeout=15_000,
                                                )
                                                auth_steps += 1
                                                if _auth_complete(page, url, has_auth_step=True):
                                                    logged_in = True
                                                    authenticated_hosts.add(host_from_url(str(page.url)))
                                                    login_state = "authenticated"
                                                    break
                                                continue
                                        except Exception as exc:
                                            login_state = "mailbox_unavailable"
                                            result["errors"].append(
                                                f"{label}: mailbox retrieval failed ({type(exc).__name__})"
                                            )
                                    if not code:
                                        if login_state != "invalid_totp_secret":
                                            login_state = "email_code_required" if mailbox else "one_time_code_required"
                                        break
                                    try:
                                        otp.fill(code)
                                    except Exception:
                                        break
                                    auth_steps += 1
                                    if not _submit(page):
                                        break
                                else:
                                    username_field = _candidate_input(
                                        page, ("username", "user name", "email", "login", "identifier")
                                    )
                                    if username_field and credentials.get("username"):
                                        try:
                                            username_field.fill(str(credentials["username"]))
                                        except Exception:
                                            username_field = None
                                        if username_field and _submit(page):
                                            auth_steps += 1
                                            try:
                                                page.wait_for_load_state("domcontentloaded", timeout=10_000)
                                            except Exception:
                                                pass
                                            continue
                                    mailbox = (profile or {}).get("mailbox") if label != "anonymous" else None
                                    page_text = str(snapshot.get("text") or "")
                                    if mailbox and re.search(
                                        r"check your email|email has been sent|we sent|magic link|check your inbox",
                                        page_text,
                                        re.I,
                                    ):
                                        try:
                                            if mailbox.get("status") != "ready":
                                                raise RuntimeError("mailbox connection is not ready")
                                            mailbox_secret = load_mailbox(data_dir or "", str(mailbox["secret_ref"]))
                                            auth_value = None
                                            for poll_index in range(10):
                                                if cancelled():
                                                    result["cancelled"] = True
                                                    break
                                                auth_value = retrieve_auth_value(
                                                    mailbox_secret,
                                                    after=auth_started,
                                                    address=str(mailbox.get("address") or ""),
                                                )
                                                if auth_value:
                                                    break
                                                if poll_index < 9:
                                                    page.wait_for_timeout(2_000)
                                            if auth_value and auth_value.get("kind") == "link":
                                                link_host = host_from_url(str(auth_value["value"]))
                                                if link_host not in context_hosts and link_host not in auth_origins:
                                                    login_state = "mailbox_link_out_of_scope"
                                                    break
                                                page.goto(
                                                    str(auth_value["value"]),
                                                    wait_until="domcontentloaded",
                                                    timeout=15_000,
                                                )
                                                auth_steps += 1
                                                if _auth_complete(page, url, has_auth_step=True):
                                                    logged_in = True
                                                    authenticated_hosts.add(host_from_url(str(page.url)))
                                                    login_state = "authenticated"
                                                    break
                                                continue
                                            if auth_value and auth_value.get("kind") == "code":
                                                login_state = "email_code_received_but_no_code_field"
                                                break
                                        except Exception as exc:
                                            login_state = "mailbox_unavailable"
                                            result["errors"].append(
                                                f"{label}: mailbox retrieval failed ({type(exc).__name__})"
                                            )
                                            break
                                    # A real human gate blocks this auth profile only. Do
                                    # not spend model calls on a visible CAPTCHA or
                                    # operator approval screen.
                                    block_reason = _auth_interaction_block(page_text)
                                    if block_reason:
                                        login_state = block_reason
                                        break

                                    # Prefer an unambiguous, local login control. A
                                    # model is only needed for non-standard interactions.
                                    safe_button = _safe_login_button(snapshot.get("buttons") or [], page_text)
                                    decision = (
                                        {"action": "submit", "submit_text": safe_button}
                                        if safe_button
                                        else action_decider(snapshot)
                                        if action_decider
                                        else {"action": "pause", "reason": "model_controller_unavailable"}
                                    )
                                    action = str((decision or {}).get("action") or "pause")
                                    if action == "complete":
                                        logged_in = _auth_complete(page, url, auth_steps > 0)
                                        if logged_in:
                                            authenticated_hosts.add(host_from_url(url))
                                            if signup_submitted:
                                                _mark_signup_completed(profile, data_dir)
                                        login_state = "authenticated" if logged_in else "unverified_login"
                                        break
                                    if action == "wait":
                                        page.wait_for_timeout(1_000)
                                        auth_steps += 1
                                        continue
                                    submit_text = str((decision or {}).get("submit_text") or "")
                                    auth_control = re.search(
                                        r"sign[ -]?in|log[ -]?in|continue|verify|next|single sign|identity|"
                                        r"send (?:a )?(?:magic )?(?:link|code)|email (?:me )?(?:a )?(?:link|code)|magic link",
                                        submit_text,
                                        re.I,
                                    )
                                    visible_control = any(
                                        submit_text.casefold() == str(button).casefold()
                                        for button in snapshot.get("buttons", [])
                                    )
                                    if (
                                        action == "submit"
                                        and auth_control
                                        and visible_control
                                        and _submit(page, submit_text)
                                    ):
                                        auth_steps += 1
                                    else:
                                        reason = str((decision or {}).get("reason") or "").strip()
                                        # A model's pause decision is not evidence that
                                        # the page itself requires human verification.
                                        if reason in {"human_verification_required", "human_approval_required"}:
                                            reason = "login_step_requires_review"
                                        login_state = reason or "model_controller_unavailable"
                                        break
                                try:
                                    page.wait_for_load_state("domcontentloaded", timeout=10_000)
                                except Exception:
                                    pass
                                if _auth_complete(page, url, auth_steps > 0):
                                    logged_in = True
                                    authenticated_hosts.add(host_from_url(url))
                                    login_state = "authenticated"
                                    if signup_submitted:
                                        _mark_signup_completed(profile, data_dir)
                                    break
                            if logged_in:
                                cookie = _target_cookies(context, context_hosts)
                                if cookie:
                                    result["auth_headers"][label] = {"Cookie": cookie}
                                if data_dir and scan_id is not None:
                                    safe_label = re.sub(r"[^A-Za-z0-9_.-]", "_", label)[:80]
                                    safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", context_host)[:120]
                                    _save_storage_state(
                                        context,
                                        Path(data_dir)
                                        / "auth-profiles"
                                        / str(scan_id)
                                        / f".{safe_label}.{safe_host}.session.json",
                                        context_hosts,
                                    )

                        response = latest_navigation_response.get("value") or response
                        _collect_page(
                            page,
                            response,
                            context_hosts,
                            page_profiles,
                            endpoint_seen,
                            endpoint_params,
                            endpoint_body_params,
                            label,
                            role,
                            policy,
                            workflow_transitions,
                            workflow_transition_seen,
                        )
                        current_url = str(page.url)
                        current_host = host_from_url(current_url)
                        if current_host in context_hosts:
                            current_key = _safe_endpoint(current_url)
                            if current_key not in visited and current_key not in queued:
                                queue.appendleft(current_url)
                                queued.add(current_key)
                        try:
                            page_links = page.locator("a[href]").evaluate_all(
                                "els => els.map(el => ({href:el.href,text:(el.innerText || el.getAttribute('aria-label') || '').trim()})).filter(el => el.href)"
                            )
                        except Exception:
                            page_links = []
                        for link_item in page_links:
                            link = str(link_item.get("href") or "") if isinstance(link_item, dict) else str(link_item)
                            link_text = str(link_item.get("text") or "") if isinstance(link_item, dict) else ""
                            explicit_signup_link = SIGNUP_URL_RE.search(link) or re.search(
                                r"sign[ -]?up|register|create (?:an? )?account", link_text, re.I
                            )
                            if should_login and explicit_signup_link and host_from_url(link) in context_hosts:
                                normalized = _safe_endpoint(link)
                                if decide(policy, url=normalized, method="GET").allowed:
                                    signup_candidates.add(normalized)
                                continue
                            # Katana and the campaign queue own general route
                            # discovery. The browser preflight follows only
                            # identity-related links so an auth check cannot
                            # delay the entire hunt by crawling the same app twice.
                            if host_from_url(link) in context_hosts and (
                                _is_auth_url(str(link))
                                or bool(ready_profiles)
                                and _is_account_route(str(link), link_text)
                                or _is_browser_workflow_route(str(link), link_text)
                            ):
                                normalized = _safe_endpoint(str(link))
                                if normalized not in visited and normalized not in queued:
                                    queue.append(normalized)
                                    queued.add(normalized)
                        if (
                            should_login
                            and not logged_in
                            and credentials.get("allow_signup")
                            and not credentials.get("signup_completed")
                            and not signup_attempted
                        ):
                            signup_candidate = next(
                                (
                                    candidate
                                    for candidate in sorted(signup_candidates)
                                    if host_from_url(candidate) in context_hosts
                                    and decide(policy, url=candidate, method="GET").allowed
                                ),
                                None,
                            )
                            if signup_candidate:
                                candidate_key = _safe_endpoint(signup_candidate)
                                if candidate_key not in visited and candidate_key not in queued:
                                    queue.appendleft(signup_candidate)
                                    queued.add(candidate_key)
                            else:
                                signup_button = _safe_signup_button(snapshot.get("buttons") or [])
                                if signup_button and _submit(page, signup_button):
                                    auth_steps += 1
                                    try:
                                        page.wait_for_load_state("domcontentloaded", timeout=10_000)
                                    except Exception:
                                        pass
                                    signup_page = str(page.url)
                                    signup_page_key = _safe_endpoint(signup_page)
                                    if signup_page_key in visited:
                                        visited.discard(signup_page_key)
                                    if signup_page_key not in queued:
                                        queue.appendleft(signup_page)
                                        queued.add(signup_page_key)
                                elif login_state == "account_not_found" or signup_first:
                                    login_state = "signup_page_not_found"

                    if (
                        should_login
                        and credentials.get("allow_signup")
                        and not credentials.get("signup_completed")
                        and not signup_attempted
                        and login_state in {"configured", "login_not_found"}
                    ):
                        login_state = "signup_page_not_found"

                    if data_dir and scan_id is not None and label != "anonymous":
                        _save_session_headers(data_dir, scan_id, label, learned_headers)
                    if label != "anonymous":
                        if profile and profile.get("kind") != "form":
                            if auth_signals["confirmed"]:
                                login_state = "authenticated"
                            elif auth_signals["rejected"]:
                                login_state = "invalid_credentials"
                            elif auth_signals["login_required"]:
                                login_state = "login_required"
                            elif auth_signals["response_seen"]:
                                login_state = "configured_unverified"
                            else:
                                login_state = "target_unreachable"
                        if login_state == "configured":
                            login_state = "login_not_found"
                        auth_results.append(
                            {
                                "label": label,
                                "role": next((p.get("role") for p in ready_profiles if p.get("label") == label), None),
                                "status": login_state,
                                "pages_mapped": len(visited),
                                "hosts": sorted(context_hosts),
                                "authenticated_hosts": sorted(host for host in authenticated_hosts if host),
                            }
                        )
                        if login_state not in {"authenticated", "configured"}:
                            gaps.append(f"auth:{label}:{login_state}")
                    context.close()
            finally:
                browser.close()
    except CyberSafetyBlocked:
        raise
    except Exception as exc:
        result["errors"].append(f"browser discovery failed ({type(exc).__name__})")
        gaps.append("browser_discovery_failed")

    for method, url, profile_label in endpoint_seen:
        endpoints.append(
            {
                "url": url,
                "method": method,
                "source": "browser",
                "auth_profile": "none" if profile_label == "anonymous" else profile_label,
                "params": sorted(endpoint_params.get((method, url, profile_label), set())),
                "body_params": sorted(endpoint_body_params.get((method, url, profile_label), set())),
            }
        )
    normalized_endpoints = []
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for endpoint in endpoints:
        host = host_from_url(str(endpoint.get("url") or ""))
        method = str(endpoint.get("method") or "GET").upper()
        if host not in original_hosts or method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            continue
        if not decide(policy, url=str(endpoint["url"]), method=method).allowed:
            continue
        key = (method, str(endpoint["url"]), str(endpoint.get("auth_profile") or ""))
        existing = seen.get(key)
        if existing is not None:
            existing["params"] = sorted(set(existing.get("params") or []) | set(endpoint.get("params") or []))
            existing["body_params"] = sorted(
                set(existing.get("body_params") or []) | set(endpoint.get("body_params") or [])
            )
            continue
        endpoint["source"] = str(endpoint.get("source") or "browser")
        normalized_endpoints.append(endpoint)
        seen[key] = endpoint
    profile = merge_profiles(page_profiles)
    profile["auth_results"] = auth_results
    profile["auth_origins"] = sorted(auth_origins)
    profile["coverage_gaps"] = list(dict.fromkeys([*(profile.get("coverage_gaps") or []), *gaps]))
    profile["endpoint_count"] = len(normalized_endpoints)
    profile["workflow_transitions"] = workflow_transitions
    result.update(
        {
            "endpoints": normalized_endpoints,
            "target_profile": profile,
            "auth_results": auth_results,
            "auth_origins": sorted(auth_origins),
        }
    )
    return result
