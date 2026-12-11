import json
import os

from open_kritt_engine.web_auth import (
    headers_for,
    load_profiles,
    primary_profile,
    secondary_profile,
    session_headers_for_url,
)
from open_kritt_engine.web_browser import _filter_storage_state


def test_headers_for_supported_kinds():
    assert headers_for("cookie", {"cookie": "sid=1"}) == ({"Cookie": "sid=1"}, None)
    assert headers_for("bearer", {"token": "abc"}) == ({"Authorization": "Bearer abc"}, None)
    assert headers_for("bearer", {"token": "Bearer abc"}) == ({"Authorization": "Bearer abc"}, None)
    basic, error = headers_for("basic", {"username": "u", "password": "p"})
    assert error is None
    assert basic["Authorization"].startswith("Basic ")
    assert headers_for("header", {"headers": {"X-API-Key": "k"}}) == ({"X-API-Key": "k"}, None)
    assert headers_for("form", {"email": "test@example.com"}) == ({}, None)
    assert headers_for("cookie", {})[1] == "cookie is empty"


def test_load_profiles_reports_missing_and_invalid_files(tmp_path):
    base = tmp_path / "auth-profiles" / "7"
    base.mkdir(parents=True)
    secret = base / "admin.json"
    secret.write_text(json.dumps({"cookie": "sid=admin"}), encoding="utf-8")
    if os.name != "nt":
        secret.chmod(0o600)
    else:
        # Windows only supports the read-only bit; treat the file as ready.
        pass
    rows = [
        {"id": 1, "label": "admin", "kind": "cookie", "role": "admin", "secret_ref": "admin.json"},
        {"id": 2, "label": "missing", "kind": "cookie", "role": None, "secret_ref": "missing.json"},
        {"id": 3, "label": "escape", "kind": "cookie", "role": None, "secret_ref": "../x.json"},
    ]
    profiles = load_profiles(rows, data_dir=tmp_path, scan_id=7)
    assert profiles[0]["status"] == "ready"
    assert profiles[0]["headers"] == {"Cookie": "sid=admin"}
    assert profiles[1]["status"] == "invalid"
    assert "missing" in profiles[1]["error"]
    assert profiles[2]["status"] == "invalid"
    assert primary_profile(profiles)["label"] == "admin"
    assert secondary_profile(profiles) is None


def test_group_readable_secret_is_rejected(tmp_path):
    if os.name == "nt":
        return
    base = tmp_path / "auth-profiles" / "7"
    base.mkdir(parents=True)
    secret = base / "leaky.json"
    secret.write_text(json.dumps({"cookie": "sid=1"}), encoding="utf-8")
    secret.chmod(0o644)
    rows = [{"id": 1, "label": "leaky", "kind": "cookie", "secret_ref": "leaky.json"}]
    profile = load_profiles(rows, data_dir=tmp_path, scan_id=7)[0]
    assert profile["status"] == "invalid"
    assert "0600" in profile["error"]


def test_form_identity_can_be_loaded_from_shared_engine_store(tmp_path):
    identity_dir = tmp_path / "web-identities"
    identity_dir.mkdir()
    secret = identity_dir / "test-identity.json"
    secret.write_text(
        json.dumps(
            {"username": "test@example.com", "password": "never-return-this", "totp_secret": "JBSWY3DPEHPK3PXP"}
        ),
        encoding="utf-8",
    )
    if os.name != "nt":
        secret.chmod(0o600)
    profiles = load_profiles(
        [{"id": 9, "label": "staging", "kind": "form", "secret_ref": "test-identity.json"}],
        data_dir=tmp_path,
        scan_id=42,
    )
    assert profiles[0]["status"] == "ready"
    assert profiles[0]["credentials"]["username"] == "test@example.com"
    assert "never-return-this" not in json.dumps(profiles[0].get("headers"))


def test_passwordless_form_identity_requires_a_linked_mailbox(tmp_path):
    identity_dir = tmp_path / "web-identities"
    identity_dir.mkdir()
    secret = identity_dir / "email-identity.json"
    secret.write_text(
        json.dumps({"email": "test@example.com", "password": "", "passwordless_login": True}),
        encoding="utf-8",
    )
    mailbox_dir = tmp_path / "web-mailboxes"
    mailbox_dir.mkdir()
    (mailbox_dir / "imap.json").write_text(
        json.dumps(
            {
                "provider": "imap",
                "host": "imap.example.test",
                "username": "mailbox@example.test",
                "password": "mailbox-password",
            }
        ),
        encoding="utf-8",
    )
    if os.name != "nt":
        secret.chmod(0o600)

    row = {"id": 10, "label": "email_user", "kind": "form", "secret_ref": "email-identity.json"}
    without_mailbox = load_profiles([row], data_dir=tmp_path, scan_id=12)[0]
    with_mailbox = load_profiles(
        [
            {
                **row,
                "mailbox_connection_id": 4,
                "mailbox_provider": "imap",
                "mailbox_status": "ready",
                "mailbox_secret_ref": "imap.json",
            }
        ],
        data_dir=tmp_path,
        scan_id=12,
    )[0]

    assert without_mailbox["status"] == "invalid"
    assert "inbox" in without_mailbox["error"]
    assert with_mailbox["status"] == "ready"


def test_browser_session_headers_are_host_and_path_limited(tmp_path):
    base = tmp_path / "auth-profiles" / "42"
    base.mkdir(parents=True)
    state = {
        "cookies": [
            {"name": "session", "value": "secret", "domain": "app.example.test", "path": "/app", "secure": True},
            {"name": "other", "value": "wrong", "domain": "idp.example.test", "path": "/", "secure": True},
        ]
    }
    session = base / ".staging.session.json"
    session.write_text(json.dumps(state), encoding="utf-8")
    if os.name != "nt":
        session.chmod(0o600)

    assert session_headers_for_url(
        data_dir=tmp_path, scan_id=42, label="staging", url="https://app.example.test/app/users"
    ) == {"Cookie": "session=secret"}
    assert (
        session_headers_for_url(data_dir=tmp_path, scan_id=42, label="staging", url="https://app.example.test/admin")
        == {}
    )


def test_browser_storage_state_excludes_auth_only_identity_provider_data():
    state = {
        "cookies": [
            {"name": "app", "value": "target-session", "domain": "app.example.test"},
            {"name": "idp", "value": "provider-session", "domain": "idp.example.test"},
        ],
        "origins": [
            {"origin": "https://app.example.test", "localStorage": [{"name": "auth", "value": "target"}]},
            {"origin": "https://idp.example.test", "localStorage": [{"name": "auth", "value": "provider"}]},
        ],
    }

    stored = _filter_storage_state(state, {"app.example.test"})

    assert [cookie["name"] for cookie in stored["cookies"]] == ["app"]
    assert [origin["origin"] for origin in stored["origins"]] == ["https://app.example.test"]
