"""Read-only retrieval of one-time login codes from configured test mailboxes."""

from __future__ import annotations

import base64
import email
import imaplib
import json
import os
import re
import socket
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.header import decode_header
from email.message import Message
from pathlib import Path
from typing import Any


def _read_json(path: Path) -> dict[str, Any]:
    mode = stat.S_IMODE(path.stat().st_mode)
    if os.name != "nt" and mode & 0o077:
        raise PermissionError(f"secret file mode {mode:o} allows group/other access; use 0600")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("mailbox secret must be a JSON object")
    return value


def load_mailbox(data_dir: str | Path, secret_ref: str) -> dict[str, Any]:
    name = str(secret_ref or "").strip()
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise ValueError("mailbox secret reference must be a plain filename")
    return _read_json(Path(data_dir) / "web-mailboxes" / name)


def _decode_part(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _message_text(message: Message) -> str:
    chunks = []
    if message.is_multipart():
        for part in message.walk():
            if (
                part.get_content_type() in {"text/plain", "text/html"}
                and part.get_content_disposition() != "attachment"
            ):
                chunks.append(_decode_part(part))
    else:
        chunks.append(_decode_part(message))
    return "\n".join(chunks)[:200_000]


def _decode_header_text(value: str) -> str:
    chunks = []
    for part, encoding in decode_header(value or ""):
        if isinstance(part, bytes):
            chunks.append(part.decode(encoding or "utf-8", errors="replace"))
        else:
            chunks.append(part)
    return "".join(chunks)


def extract_auth_value(text: str, *, after: float, address: str = "") -> dict[str, Any] | None:
    """Extract only a likely OTP or link; never return email content to a model."""

    if not text:
        return None
    compact = re.sub(r"\s+", " ", text)
    code = re.search(r"(?i)(?:code|verification|one.time|security|otp)[^0-9]{0,40}(\d{6,8})", compact)
    if not code:
        code = re.search(r"\b(\d{6})\b", compact)
    if code:
        return {"kind": "code", "value": code.group(1), "received_after": after}
    for candidate in re.findall(r"https?://[^\s\"'<>]+", compact):
        candidate = candidate.rstrip(".,);]")
        try:
            parsed = urllib.parse.urlsplit(candidate)
        except ValueError:
            continue
        auth_link = re.search(r"login|magic|verify|auth|token|callback|password|signin|sso", parsed.path, re.I)
        auth_query = re.search(r"token|code|state|key|ticket", parsed.query, re.I)
        if parsed.scheme == "https" and parsed.hostname and len(candidate) < 4096 and (auth_link or auth_query):
            return {"kind": "link", "value": candidate, "received_after": after}
    return None


def _imap_recent(secret: dict[str, Any], *, after: float, address: str) -> dict[str, Any] | None:
    host = str(secret.get("host") or "").strip()
    username = str(secret.get("username") or "").strip()
    password = str(secret.get("password") or "")
    port = int(secret.get("port") or 993)
    if not host or not username or not password:
        raise ValueError("IMAP host, username, or password is missing")
    client = imaplib.IMAP4_SSL(host, port, timeout=15)
    try:
        client.login(username, password)
        status, _ = client.select("INBOX", readonly=True)
        if status != "OK":
            raise RuntimeError("could not open test mailbox inbox")
        since = datetime.fromtimestamp(max(0, after - 120), timezone.utc).strftime("%d-%b-%Y")
        status, data = client.search(None, "SINCE", since)
        if status != "OK" or not data or not data[0]:
            return None
        message_ids = data[0].split()[-20:]
        for message_id in reversed(message_ids):
            status, rows = client.fetch(message_id, "(BODY.PEEK[] INTERNALDATE)")
            if status != "OK":
                continue
            raw = next((row[1] for row in rows if isinstance(row, tuple) and isinstance(row[1], bytes)), None)
            if raw is None:
                continue
            message = email.message_from_bytes(raw)
            try:
                received = email.utils.parsedate_to_datetime(message.get("Date", "")) if message.get("Date") else None
            except (TypeError, ValueError, OverflowError):
                received = None
            if received and received.timestamp() < after - 30:
                continue
            recipients = str(message.get("To", "")).lower()
            if address and address.lower() not in recipients and username.lower() not in recipients:
                continue
            found = extract_auth_value(_message_text(message), after=after, address=address)
            if found:
                return found
        return None
    finally:
        try:
            client.logout()
        except Exception:
            pass


def _oauth_access_token(secret: dict[str, Any]) -> str:
    if float(secret.get("expires_at") or 0) > time.time() + 60 and secret.get("access_token"):
        return str(secret["access_token"])
    provider = str(secret.get("provider") or "").lower()
    if provider == "gmail":
        token_url = "https://oauth2.googleapis.com/token"
    elif provider == "microsoft_graph":
        tenant = str(secret.get("tenant") or "common")
        token_url = f"https://login.microsoftonline.com/{urllib.parse.quote(tenant, safe='')}/oauth2/v2.0/token"
    else:
        raise ValueError("unsupported mailbox provider")
    form = urllib.parse.urlencode(
        {
            "client_id": secret.get("client_id", ""),
            "client_secret": secret.get("client_secret", ""),
            "refresh_token": secret.get("refresh_token", ""),
            "grant_type": "refresh_token",
        }
    ).encode()
    request = urllib.request.Request(
        token_url, data=form, headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        token = json.loads(response.read(64_000).decode("utf-8"))
    access = str(token.get("access_token") or "")
    if not access:
        raise RuntimeError("mailbox OAuth refresh did not return an access token")
    secret["access_token"] = access
    secret["expires_at"] = time.time() + int(token.get("expires_in") or 3600)
    if token.get("refresh_token"):
        secret["refresh_token"] = token["refresh_token"]
    return access


def _oauth_recent(secret: dict[str, Any], *, after: float, address: str) -> dict[str, Any] | None:
    provider = str(secret.get("provider") or "").lower()
    access = _oauth_access_token(secret)
    if provider == "gmail":
        query = urllib.parse.urlencode({"maxResults": 20, "q": f"after:{int(after - 120)}"})
        base = "https://gmail.googleapis.com/gmail/v1/users/me"
        with urllib.request.urlopen(
            urllib.request.Request(f"{base}/messages?{query}", headers={"Authorization": f"Bearer {access}"}),
            timeout=15,
        ) as response:
            message_list = json.loads(response.read(64_000).decode("utf-8"))
        for item in message_list.get("messages", []):
            with urllib.request.urlopen(
                urllib.request.Request(
                    f"{base}/messages/{urllib.parse.quote(str(item.get('id', '')), safe='')}?format=full",
                    headers={"Authorization": f"Bearer {access}"},
                ),
                timeout=15,
            ) as response:
                message = json.loads(response.read(512_000).decode("utf-8"))
            headers = {
                str(row.get("name", "")).lower(): str(row.get("value", ""))
                for row in message.get("payload", {}).get("headers", [])
            }
            if address and address.lower() not in (headers.get("to", "") + headers.get("delivered-to", "")).lower():
                continue
            body = _gmail_body(message.get("payload", {}))
            found = extract_auth_value(body, after=after, address=address)
            if found:
                return found
        return None
    if provider == "microsoft_graph":
        params = urllib.parse.urlencode(
            {
                "$top": "20",
                "$orderby": "receivedDateTime desc",
                "$select": "receivedDateTime,body,toRecipients",
                "$filter": f"receivedDateTime ge {datetime.fromtimestamp(after - 120, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
            }
        )
        url = f"https://graph.microsoft.com/v1.0/me/messages?{params}"
        with urllib.request.urlopen(
            urllib.request.Request(url, headers={"Authorization": f"Bearer {access}"}), timeout=15
        ) as response:
            rows = json.loads(response.read(1_000_000).decode("utf-8")).get("value", [])
        for row in rows:
            recipients = " ".join(
                str(item.get("emailAddress", {}).get("address", "")) for item in row.get("toRecipients", [])
            ).lower()
            if address and address.lower() not in recipients:
                continue
            body = str(row.get("body", {}).get("content", ""))[:200_000]
            found = extract_auth_value(body, after=after, address=address)
            if found:
                return found
        return None
    raise ValueError("unsupported mailbox provider")


class MailboxCheckError(RuntimeError):
    """A safe, user-facing mailbox preflight failure."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _persist_mailbox_secret(path: Path, secret: dict[str, Any]) -> None:
    """Atomically persist OAuth refreshes without relaxing secret-file permissions."""

    descriptor, temporary_name = tempfile.mkstemp(prefix=".mailbox-", dir=str(path.parent))
    temporary = Path(temporary_name)
    try:
        if os.name != "nt":
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(secret, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            os.chmod(path, 0o600)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def check_mailbox(
    data_dir: str | Path,
    secret_ref: str,
    *,
    expected_address: str = "",
) -> dict[str, str]:
    """Verify mailbox access without reading or returning any message contents."""

    try:
        secret = load_mailbox(data_dir, secret_ref)
    except (OSError, ValueError, PermissionError) as exc:
        raise MailboxCheckError(
            "mailbox_secret_unavailable", "Mailbox credentials are missing, unreadable, or insecure."
        ) from exc

    provider = str(secret.get("provider") or "imap").lower()
    if provider == "imap":
        host = str(secret.get("host") or "").strip()
        username = str(secret.get("username") or "").strip()
        password = str(secret.get("password") or "")
        if not host or not username or not password:
            raise MailboxCheckError("mailbox_secret_incomplete", "IMAP credentials are incomplete.")
        client = None
        try:
            client = imaplib.IMAP4_SSL(host, int(secret.get("port") or 993), timeout=15)
            client.login(username, password)
            status, _data = client.select("INBOX", readonly=True)
            if status != "OK":
                raise MailboxCheckError("mailbox_inbox_unavailable", "The mailbox inbox could not be opened.")
        except imaplib.IMAP4.error as exc:
            raise MailboxCheckError(
                "mailbox_login_failed", "The mailbox server rejected the saved credentials."
            ) from exc
        except (OSError, socket.gaierror, TimeoutError) as exc:
            raise MailboxCheckError("mailbox_unavailable", "The mailbox server could not be reached.") from exc
        finally:
            if client is not None:
                try:
                    client.logout()
                except Exception:
                    pass
        return {"provider": provider, "status": "ready"}

    if provider not in {"gmail", "microsoft_graph"}:
        raise MailboxCheckError("mailbox_provider_unsupported", "The mailbox provider is unsupported.")

    before = (secret.get("access_token"), secret.get("refresh_token"), secret.get("expires_at"))
    try:
        access_token = _oauth_access_token(secret)
        url = (
            "https://gmail.googleapis.com/gmail/v1/users/me/profile"
            if provider == "gmail"
            else "https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName"
        )
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {access_token}"})
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read(64_000).decode("utf-8"))
        if not isinstance(payload, dict):
            raise MailboxCheckError(
                "mailbox_profile_invalid", "The mailbox provider returned an invalid account response."
            )
    except MailboxCheckError:
        raise
    except urllib.error.HTTPError as exc:
        if exc.code in {400, 401, 403}:
            raise MailboxCheckError(
                "mailbox_authorization_failed", "Mailbox authorization was rejected; reconnect or check it in Settings."
            ) from exc
        raise MailboxCheckError("mailbox_unavailable", "The mailbox provider could not be reached.") from exc
    except (urllib.error.URLError, OSError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        raise MailboxCheckError(
            "mailbox_unavailable", "The mailbox provider could not be reached or validated."
        ) from exc

    after = (secret.get("access_token"), secret.get("refresh_token"), secret.get("expires_at"))
    if before != after:
        try:
            name = str(secret_ref or "").strip()
            if not name or "/" in name or "\\" in name or name.startswith("."):
                raise ValueError("invalid secret reference")
            _persist_mailbox_secret(Path(data_dir) / "web-mailboxes" / name, secret)
        except (OSError, ValueError) as exc:
            raise MailboxCheckError(
                "mailbox_secret_update_failed", "Refreshed mailbox credentials could not be saved securely."
            ) from exc
    account_address = (
        payload.get("emailAddress") if provider == "gmail" else payload.get("mail") or payload.get("userPrincipalName")
    )
    if not isinstance(account_address, str) or not account_address.strip():
        raise MailboxCheckError("mailbox_profile_invalid", "The mailbox provider returned no account address.")
    if expected_address and account_address.strip().lower() != expected_address.strip().lower():
        raise MailboxCheckError(
            "mailbox_account_mismatch", "The connected mailbox account does not match the saved address."
        )
    return {"provider": provider, "status": "ready"}


def _gmail_body(payload: dict[str, Any]) -> str:
    chunks = []
    data = payload.get("body", {}).get("data")
    if data:
        try:
            chunks.append(base64.urlsafe_b64decode(data + "==").decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            pass
    for part in payload.get("parts", []):
        chunks.append(_gmail_body(part))
    return "\n".join(chunks)[:200_000]


def retrieve_auth_value(
    secret: dict[str, Any],
    *,
    after: float,
    address: str = "",
) -> dict[str, Any] | None:
    provider = str(secret.get("provider") or "imap").lower()
    if provider == "imap":
        return _imap_recent(secret, after=after, address=address)
    if provider in {"gmail", "microsoft_graph"}:
        return _oauth_recent(secret, after=after, address=address)
    raise ValueError("unsupported mailbox provider")


def generate_totp(secret: str, *, timestamp: float | None = None) -> str:
    """Generate a six-digit RFC 6238 code without exposing the seed."""

    import hashlib
    import hmac
    import struct

    normalized = re.sub(r"\s+", "", str(secret or "")).upper()
    key = base64.b32decode(normalized + "=" * ((8 - len(normalized) % 8) % 8))
    counter = int((timestamp or time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{number:06d}"
