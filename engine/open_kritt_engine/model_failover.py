"""Model/provider failover when a harness rejects the current choice."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .harnesses import normalize_model_provider, scan_model_provider

# Prefer rotating away from these immediately (same-model retries are usually useless).
PREFERRED_FAILOVER_CODES = frozenset(
    {
        "model_access_denied",
        "model_unavailable",
        "model_capacity",
        "rate_limited",
        "provider_throttled",
        "account_quota_limited",
        "quota_exceeded",
        "auth_failed",
        "provider_rejected",
        "provider_unavailable",
        "invalid_output",
        "invalid_output_schema",
        "invalid_request",
        "timeout",
        "network_error",
        "model_process_error",
        "harness_failed",
    }
)

# Truly local/config problems — rotating models will not help.
NO_FAILOVER_CODES = frozenset(
    {
        "configuration_error",
        "start_failed",
        # A policy refusal is an intentional safety decision. Automatically
        # sending the same request to another model/provider would route around it.
        "cyber_safety_blocked",
    }
)

SAFETY_REFUSAL_CODES = frozenset(
    {
        "content_policy_violation",
        "moderation_blocked",
        "policy_blocked",
        "request_rejected_for_safety",
        "safety_policy_violation",
    }
)
SAFETY_REFUSAL_MARKERS = (
    "flagged for possible cybersecurity risk",
    "trusted access for cyber program",
    "openai has flagged these tasks as unauthorized",
    "cybersecurity safety policy",
    "cyber security safety policy",
    "request was blocked under its safety policy",
)


class CyberSafetyBlocked(RuntimeError):
    """A model refused a cyber task; pause and preserve the scan for review."""


def cyber_safety_block_message(exc: Any) -> str:
    if isinstance(exc, CyberSafetyBlocked):
        return str(exc)
    public_message = str(getattr(exc, "public_message", "") or "").strip()
    detail = public_message or "The model refused this cybersecurity request under its safety policy."
    return f"Cyber access blocked. {detail} Diagnostic: cyber_safety_blocked."


def is_policy_refusal(exc: Any) -> bool:
    """Recognize an explicit safety refusal before considering model rotation."""

    code = str(getattr(exc, "code", "") or "").strip().lower()
    if code in {"cyber_safety_blocked", *SAFETY_REFUSAL_CODES}:
        return True
    message = f"{getattr(exc, 'public_message', '') or ''} {exc or ''}".lower()
    return any(marker in message for marker in SAFETY_REFUSAL_MARKERS)


@dataclass(frozen=True)
class ModelAttempt:
    model: str
    model_provider: str

    @property
    def key(self) -> tuple[str, str]:
        return (self.model_provider, self.model)


def parse_model_attempt(raw: Any, *, default_provider: str) -> ModelAttempt | None:
    text = str(raw or "").strip()
    if not text:
        return None
    provider = normalize_model_provider(default_provider) or "openrouter"
    model = text
    if "/" in text:
        # Prefer explicit "provider/model" only when the left side is a known product
        # provider id. AlwaysData-style slugs like "freemodel/gpt-5.4" are model names
        # routed through a Codex CLI provider (often opencode), not open-kritt providers.
        left, right = text.split("/", 1)
        left_norm = normalize_model_provider(left)
        if left_norm in {"codex", "claude", "openrouter"} and right.strip():
            provider = left_norm
            model = right.strip()
        else:
            model = text
    if not model:
        return None
    return ModelAttempt(model=model, model_provider=provider)


def scan_model_attempt_chain(
    scan: dict[str, Any],
    *,
    default_provider: str | None = None,
    db: Any | None = None,
) -> list[ModelAttempt]:
    """Return only the model selected for this scan.

    Provider/catalog rotation changes the scan's configured model without the
    operator's consent and can turn a recoverable harness failure into a
    second, unrelated failure. A failed attempt is retried on this same model
    by the worker's retry policy; model choice remains pinned to the scan.
    ``db`` stays in the signature for compatibility with existing callers.
    """

    primary_provider = scan_model_provider(scan, default_provider)
    primary_model = str(scan.get("model") or "").strip()
    chain: list[ModelAttempt] = []
    seen: set[tuple[str, str]] = set()

    def add(attempt: ModelAttempt | None) -> None:
        if attempt is None or attempt.key in seen:
            return
        seen.add(attempt.key)
        chain.append(attempt)

    if primary_model:
        add(ModelAttempt(model=primary_model, model_provider=primary_provider))
    return chain


def next_model_attempt(
    model_attempts: list[ModelAttempt],
    blocked_models: set[tuple[str, str]],
) -> ModelAttempt | None:
    """First unblocked model in the chain, or None when every model is blocked.

    Returning None (rather than falling back to the last chain entry) is what
    lets the worker fail a step with a clear exhaustion error instead of
    burning repeated attempts on a model already known to be broken.
    """

    return next((item for item in model_attempts if item.key not in blocked_models), None)


def should_failover_harness_error(exc: Any) -> bool:
    """Rotate for recoverable errors, but never for an explicit policy refusal.

    Policy refusals are intentionally non-retryable across models and providers.
    """

    if isinstance(exc, CyberSafetyBlocked):
        return False
    code = getattr(exc, "code", None)
    if is_policy_refusal(exc):
        return False
    if not isinstance(code, str) or not code:
        # Non-HarnessError (schema validation, etc.): still try another model.
        return True
    if code in NO_FAILOVER_CODES:
        return False
    return True
