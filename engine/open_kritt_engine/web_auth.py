"""Load live-target auth profile metadata and its 0600 secret files.

The database stores only ``label``/``kind``/``role``/``secret_ref``. A profile is
usable when the referenced JSON file exists under
``ENGINE_DATA_DIR/auth-profiles/<scan_id>/`` and is not readable by group/other.
Missing or insecure files never fall back to anonymous or shared credentials.
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PROFILE_KINDS = {"cookie", "bearer", "basic", "header", "form"}


def _read_secret(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None, "secret file is missing"
    # Windows exposes only the read-only bit through stat; ACLs are the real
    # control there, so the POSIX group/other check is Unix-only.
    if os.name != "nt" and mode & 0o077:
        return None, f"secret file mode {mode:o} allows group/other access; use 0600"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, "secret file is not readable JSON"
    return (data if isinstance(data, dict) else None), None


def headers_for(kind: str, secret: dict[str, Any]) -> tuple[dict[str, str], str | None]:
    kind = str(kind or "").lower()
    if kind == "cookie":
        cookie = str(secret.get("cookie") or "").strip()
        return ({"Cookie": cookie}, None) if cookie else ({}, "cookie is empty")
    if kind == "bearer":
        token = str(secret.get("token") or secret.get("authorization") or "").strip()
        if not token:
            return {}, "token is empty"
        return ({"Authorization": token if token.lower().startswith("bearer ") else f"Bearer {token}"}, None)
    if kind == "basic":
        username = str(secret.get("username") or "")
        password = str(secret.get("password") or "")
        if not username:
            return {}, "username is empty"
        encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
        return {"Authorization": f"Basic {encoded}"}, None
    if kind == "header":
        raw = secret.get("headers")
        if not isinstance(raw, dict):
            return {}, "headers object is missing"
        headers = {str(key): str(value) for key, value in raw.items() if str(key).strip()}
        return (headers, None) if headers else ({}, "headers object is empty")
    if kind == "form":
        username = str(secret.get("username") or secret.get("email") or "").strip()
        if not username:
            return {}, "username or email is missing"
        return {}, None
    return {}, f"unknown profile kind: {kind}"


def _mailbox_error(row: dict[str, Any], data_dir: str | Path) -> str | None:
    """Validate mailbox readiness and secret shape without exposing values."""

    if row.get("mailbox_connection_id") is None:
        return None
    if str(row.get("mailbox_status") or "").lower() != "ready":
        return "configured mailbox is not ready; run its mailbox health check"
    secret_ref = str(row.get("mailbox_secret_ref") or "")
    if not secret_ref or "/" in secret_ref or "\\" in secret_ref or secret_ref.startswith("."):
        return "mailbox secret reference is invalid"
    secret, error = _read_secret(Path(data_dir) / "web-mailboxes" / secret_ref)
    if secret is None:
        return f"mailbox credential file is unavailable: {error or 'invalid secret'}"
    provider = str(row.get("mailbox_provider") or secret.get("provider") or "").lower()
    if provider == "imap":
        if not all(str(secret.get(key) or "").strip() for key in ("host", "username", "password")):
            return "mailbox credential file is missing IMAP host, username, or password"
    elif provider in {"gmail", "microsoft_graph"}:
        if not all(str(secret.get(key) or "").strip() for key in ("client_id", "client_secret", "refresh_token")):
            return "mailbox credential file is missing OAuth refresh credentials"
    else:
        return "mailbox provider is unsupported"
    return None


def load_profiles(rows: list[dict[str, Any]], *, data_dir: str | Path, scan_id: int) -> list[dict[str, Any]]:
    """Resolve DB rows into usable header maps. Never raises on bad files."""

    base = Path(data_dir) / "auth-profiles" / str(scan_id)
    profiles: list[dict[str, Any]] = []
    for row in rows:
        label = str(row.get("label") or "")
        secret_ref = str(row.get("secret_ref") or "")
        kind = str(row.get("kind") or "cookie").lower()
        headers: dict[str, str] = {}
        credentials: dict[str, Any] = {}
        error: str | None = None
        mailbox_error = _mailbox_error(row, data_dir)
        if not secret_ref or "/" in secret_ref or "\\" in secret_ref or secret_ref.startswith("."):
            error = "secret_ref is not a plain filename"
        elif kind not in PROFILE_KINDS:
            error = f"unknown profile kind: {kind}"
        else:
            secret_path = base / secret_ref
            secret, error = _read_secret(secret_path)
            if secret is None:
                secret_path = Path(data_dir) / "web-identities" / secret_ref
                shared_secret, shared_error = _read_secret(secret_path)
                if shared_secret is not None:
                    secret, error = shared_secret, None
                else:
                    error = shared_error or error
            if secret is not None:
                headers, error = headers_for(kind, secret)
                if kind == "form" and not error:
                    credentials = {
                        "username": str(secret.get("username") or secret.get("email") or ""),
                        "password": str(secret.get("password") or ""),
                        "email": str(secret.get("email") or ""),
                        "totp_secret": str(secret.get("totp_secret") or ""),
                        "login_url": str(secret.get("login_url") or ""),
                        "passwordless_login": secret.get("passwordless_login") is True,
                        "allow_signup": secret.get("allow_signup") is True,
                        "password_generated": secret.get("password_generated") is True,
                        "signup_completed": secret.get("signup_completed") is True,
                        "signup_url": str(secret.get("signup_url") or ""),
                        "secret_ref": secret_ref,
                        "shared_identity": secret_path.parent.name == "web-identities",
                    }
                    if not credentials["password"] and not credentials["passwordless_login"]:
                        error = "target account password is missing; a mailbox is only a verification inbox"
                    if credentials["passwordless_login"] and not row.get("mailbox_connection_id"):
                        error = "passwordless sign-in is enabled but no verification inbox is attached"
                    if credentials["allow_signup"] and (not credentials["email"] or not credentials["password"]):
                        error = "signup requires a test email and target account password"
                    if credentials["allow_signup"] and not row.get("mailbox_connection_id"):
                        error = "signup is enabled but no verification inbox is attached to this profile"
        if not error and mailbox_error and (credentials.get("passwordless_login") or credentials.get("allow_signup")):
            error = mailbox_error
        ready = bool(
            not error
            and (
                headers
                or kind == "form"
                and credentials.get("username")
                and (credentials.get("password") or credentials.get("passwordless_login"))
            )
        )
        profiles.append(
            {
                "id": row.get("id"),
                "label": label,
                "kind": kind,
                "role": row.get("role"),
                "status": "ready" if ready else "invalid",
                "error": error,
                "mailbox_error": mailbox_error,
                "headers": headers,
                "credentials": credentials,
                "mailbox": (
                    {
                        "id": row.get("mailbox_connection_id"),
                        "provider": row.get("mailbox_provider"),
                        "address": row.get("mailbox_address"),
                        "secret_ref": row.get("mailbox_secret_ref"),
                        "status": row.get("mailbox_status"),
                    }
                    if row.get("mailbox_connection_id") is not None
                    else None
                ),
            }
        )
    return profiles


def session_headers_for_url(
    *,
    data_dir: str | Path,
    scan_id: int,
    label: str,
    url: str,
) -> dict[str, str]:
    """Read one profile's protected browser session material for an exact URL."""

    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme not in {"http", "https"} or not host:
            return {}
    except ValueError:
        return {}
    safe_label = "".join(char if char.isalnum() or char in "_.-" else "_" for char in label)[:80]
    safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", host)[:120]
    base = Path(data_dir) / "auth-profiles" / str(scan_id)
    learned: dict[str, str] = {}
    for learned_path in (
        base / f".{safe_label}.{safe_host}.session-headers.json",
        base / f".{safe_label}.session-headers.json",
    ):
        learned_data, error = _read_secret(learned_path)
        if not error and learned_data:
            host_headers = learned_data.get(host)
            if isinstance(host_headers, dict):
                learned.update({str(key): str(value) for key, value in host_headers.items() if str(key).strip()})
                break

    state_path = base / f".{safe_label}.{safe_host}.session.json"
    if not state_path.exists():
        state_path = base / f".{safe_label}.session.json"
    state, state_error = _read_secret(state_path)
    if state_error or not state:
        return learned
    now = __import__("time").time()
    cookies: list[str] = []
    for cookie in state.get("cookies") or []:
        domain = str(cookie.get("domain") or "").lstrip(".").lower()
        path = str(cookie.get("path") or "/")
        name = str(cookie.get("name") or "")
        value = str(cookie.get("value") or "")
        if not name or not value or not (host == domain or host.endswith("." + domain)):
            continue
        if cookie.get("secure") and parts.scheme != "https":
            continue
        try:
            expires = float(cookie.get("expires") or -1)
        except (TypeError, ValueError):
            expires = -1
        if expires > 0 and expires <= now:
            continue
        if path != "/" and not (parts.path == path or parts.path.startswith(path.rstrip("/") + "/")):
            continue
        cookies.append(f"{name}={value}")
    if cookies and not any(key.lower() == "cookie" for key in learned):
        learned["Cookie"] = "; ".join(cookies)
    return learned


def primary_profile(profiles: list[dict[str, Any]]) -> dict[str, Any] | None:
    for profile in profiles:
        if profile.get("headers"):
            return profile
    return None


def secondary_profile(profiles: list[dict[str, Any]]) -> dict[str, Any] | None:
    ready = [profile for profile in profiles if profile.get("headers")]
    return ready[1] if len(ready) > 1 else None
