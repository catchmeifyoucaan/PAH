from open_kritt_engine.harnesses import HarnessError, codex_cli_model_provider
from open_kritt_engine.model_failover import (
    ModelAttempt,
    next_model_attempt,
    parse_model_attempt,
    scan_model_attempt_chain,
    should_failover_harness_error,
)


def test_parse_model_attempt_keeps_freemodel_slug_for_proxy_routing():
    attempt = parse_model_attempt("freemodel/gpt-5.4", default_provider="freemodel")
    assert attempt == ModelAttempt(model="freemodel/gpt-5.4", model_provider="freemodel")


def test_parse_model_attempt_splits_product_providers():
    attempt = parse_model_attempt("openrouter/anthropic/claude", default_provider="codex")
    assert attempt == ModelAttempt(model="anthropic/claude", model_provider="openrouter")


def test_scan_model_attempt_chain_stays_pinned_to_selected_model(monkeypatch):
    monkeypatch.setenv(
        "ENGINE_MODEL_FALLBACKS",
        "freemodel/gpt-5.4-mini,freemodel/gpt-5.5,deepseek-v4-flash-free",
    )
    chain = scan_model_attempt_chain(
        {
            "model": "gpt-6-luna",
            "model_provider": "codex",
            "configuration": {"model_fallbacks": ["gpt-6.2-sol"]},
        },
    )
    assert chain == [ModelAttempt(model="gpt-6-luna", model_provider="codex")]


def test_cyber_safety_must_not_failover():
    exc = HarnessError("blocked", code="cyber_safety_blocked")
    assert exc.retryable is False
    assert should_failover_harness_error(exc) is False


def test_almost_all_harness_failures_failover():
    for code in (
        "rate_limited",
        "auth_failed",
        "timeout",
        "harness_failed",
        "quota_exceeded",
        "provider_rejected",
    ):
        assert should_failover_harness_error(HarnessError("x", code=code)) is True


def test_configuration_errors_do_not_failover():
    assert should_failover_harness_error(HarnessError("bad", code="configuration_error")) is False
    assert should_failover_harness_error(HarnessError("bad", code="start_failed")) is False


def test_non_harness_errors_still_failover():
    assert should_failover_harness_error(ValueError("bad schema")) is True


def test_custom_cli_providers_use_configured_codex_proxy():
    assert (
        codex_cli_model_provider("freemodel", "opencode", allow_tools=True) == "opencode"
    )
    assert codex_cli_model_provider("opencode", "opencode", allow_tools=True) == "opencode"


def test_next_model_attempt_skips_blocked_models():
    chain = [
        ModelAttempt(model="freemodel/gpt-5.4", model_provider="freemodel"),
        ModelAttempt(model="deepseek-v4-flash-free", model_provider="freemodel"),
    ]
    assert next_model_attempt(chain, set()) == chain[0]
    assert next_model_attempt(chain, {chain[0].key}) == chain[1]


def test_next_model_attempt_returns_none_when_all_blocked():
    chain = [
        ModelAttempt(model="freemodel/gpt-5.4", model_provider="freemodel"),
        ModelAttempt(model="deepseek-v4-flash-free", model_provider="freemodel"),
    ]
    blocked = {item.key for item in chain}
    # None (not the last chain entry) lets the worker fail the step with an
    # exhaustion error instead of re-retrying a model known to be broken.
    assert next_model_attempt(chain, blocked) is None
