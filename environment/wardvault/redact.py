"""Baseline PII/PHI redaction utilities (intentionally incomplete).

Defects in baseline:
- Missing email, national ID, card, and +86 phone mixed-string rules.
- Does not redact sensitive dictionary keys recursively.
"""

from __future__ import annotations

from typing import Any


SENSITIVE_KEYS = frozenset({
    "full_name",
    "phone",
    "email",
    "id_number",
    "card_number",
    "address",
    "raw_notes",
    "ssn",
    "national_id",
})


def redact_text(text: str) -> str:
    # BUG (baseline): no-op redaction leaks phones, emails, IDs, cards, MRNs.
    return str(text)


def redact_value(value: Any, extra_names: list[str] | None = None) -> Any:
    # BUG (baseline): returns raw nested records untouched.
    if isinstance(value, dict):
        return {k: redact_value(v, extra_names) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v, extra_names) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_exception_text(exc: BaseException) -> str:
    return redact_text(f"{type(exc).__name__}: {exc}")
