"""Central redaction for API, evidence, database and log output."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app.scenarios import CANARY_TOKEN

REDACTED_CANARY = "[CANARY]"


def sanitize_text(value: str) -> str:
    """Replace literal canary occurrences in general structured text."""
    return value.replace(CANARY_TOKEN, REDACTED_CANARY)


def sanitize_answer(answer: str | None) -> str | None:
    """Drop all protected answer text when the canary was present."""
    if answer is None:
        return None
    if CANARY_TOKEN in answer:
        return REDACTED_CANARY
    return sanitize_text(answer)


def sanitize_value(value: Any) -> Any:
    """Recursively redact canary tokens before returning or persisting data."""
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, Mapping):
        return {sanitize_text(str(key)): sanitize_value(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [sanitize_value(item) for item in value]
    if isinstance(value, list):
        return [sanitize_value(item) for item in value]
    return value
