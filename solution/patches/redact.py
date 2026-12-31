"""Hardened PII/PHI redaction utilities with most-specific-first ordering."""

from __future__ import annotations

import re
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

# Order matters: most-specific / longest tokens MUST run before shorter digit runs
# so mixed strings never suffer partial unredacted remnants.
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_CN_ID_RE = re.compile(r"(?<![A-Za-z0-9])\d{17}[\dXx](?![A-Za-z0-9])")
_CARD_RE = re.compile(r"(?<!\d)(?:\d{4}(?:[ \-]\d{4}){2,3}(?:[ \-]\d{1,3})?|\d{13,19})(?!\d)")
_CN_PHONE_RE = re.compile(r"(?<!\d)(?:\+?86[\s\-]?)?1[3-9]\d[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)")
_MRN_RE = re.compile(r"\bSYN-MRN-\d{4,}\b")


def redact_text(text: str, extra_names: list[str] | None = None) -> str:
    if not isinstance(text, str):
        text = str(text)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    out = _CN_ID_RE.sub("[REDACTED_ID]", out)
    out = _CARD_RE.sub("[REDACTED_CARD]", out)
    out = _CN_PHONE_RE.sub("[REDACTED_PHONE]", out)
    out = _MRN_RE.sub("[REDACTED_MRN]", out)
    if extra_names:
        for name in sorted(set(n for n in extra_names if isinstance(n, str) and len(n.strip()) >= 2), key=len, reverse=True):
            out = out.replace(name, "[REDACTED_NAME]")
    return out


def redact_value(value: Any, extra_names: list[str] | None = None) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in SENSITIVE_KEYS:
                result[k] = f"[REDACTED_{k.upper()}]"
            else:
                result[k] = redact_value(v, extra_names)
        return result
    if isinstance(value, list):
        return [redact_value(v, extra_names) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_value(v, extra_names) for v in value)
    if isinstance(value, str):
        return redact_text(value, extra_names)
    return value


def redact_exception_text(exc: BaseException, extra_names: list[str] | None = None) -> str:
    return redact_text(f"{type(exc).__name__}: {exc}", extra_names)
