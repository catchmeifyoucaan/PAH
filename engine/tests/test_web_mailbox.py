from open_kritt_engine.web_mailbox import extract_auth_value, generate_totp


def test_extract_auth_value_returns_only_recent_style_otp_or_auth_link():
    code = extract_auth_value("Your security code is 381204. Ignore other content.", after=100, address="test@example.test")
    assert code == {"kind": "code", "value": "381204", "received_after": 100}

    link = extract_auth_value(
        "Sign in with this magic link https://login.example.test/magic?token=opaque",
        after=100,
    )
    assert link and link["kind"] == "link"
    assert "opaque" in link["value"]

    tracking = extract_auth_value("Visit https://news.example.test/story for more.", after=100)
    assert tracking is None


def test_generate_totp_matches_rfc6238_six_digit_code():
    assert generate_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", timestamp=59) == "287082"
