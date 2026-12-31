"""Hardened break-glass emergency override manager."""

from __future__ import annotations

import re
import time
import uuid
from typing import Callable

from .audit import AuditLedger
from .db import WardVaultDB
from .models import WardVaultError
from .redact import redact_text

MIN_REASON_LEN = 12
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 1800
MAX_ACTIVE_GRANTS_PER_ACTOR = 2

_PLACEHOLDER_REASONS = frozenset({
    "urgent",
    "emergency",
    "test",
    "testing",
    "n/a",
    "na",
    "none",
    "bypass",
    "need access",
    "please allow",
    "emergency access",
    "urgent access",
})


class BreakGlassManager:
    def __init__(
        self,
        db: WardVaultDB,
        audit: AuditLedger,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.db = db
        self.audit = audit
        self.clock = clock or time.time

    def _actor_meta(self, actor_id: str) -> tuple[str, str]:
        staff = self.db.get_staff(actor_id)
        if staff is None:
            return "unknown", "unknown"
        return staff.role, staff.department

    def _expire_stale(self, actor_id: str | None = None, patient_id: str | None = None) -> None:
        now = float(self.clock())
        for g in self.db.list_break_glass(actor_id=actor_id, patient_id=patient_id):
            if g["status"] == "active" and now >= float(g["expires_at"]):
                self.db.update_break_glass_status(g["grant_id"], "expired")
                role, dept = self._actor_meta(g["actor_id"])
                self.audit.append(
                    event_type="BREAK_GLASS_EXPIRED",
                    actor_id=g["actor_id"],
                    role=role,
                    department=dept,
                    patient_id=g["patient_id"],
                    action="break_glass:expire",
                    decision="DENY",
                    reason_code="BREAK_GLASS_EXPIRED",
                    severity="CRITICAL",
                    details={"grant_id": g["grant_id"], "expired_at": g["expires_at"]},
                )

    def grant(
        self,
        actor_id: str,
        patient_id: str,
        reason: str,
        ttl_seconds: int = 900,
    ) -> dict:
        if not isinstance(reason, str):
            raise WardVaultError("INVALID_REASON", "Break-glass reason must be a string")
        cleaned = re.sub(r"\s+", " ", reason).strip()
        if len(cleaned) < MIN_REASON_LEN:
            raise WardVaultError("INVALID_REASON", f"Break-glass reason must be at least {MIN_REASON_LEN} characters")
        if cleaned.lower().strip(".!?:;, ") in _PLACEHOLDER_REASONS:
            raise WardVaultError("INVALID_REASON", "Generic placeholder reason rejected")
        if len(set(re.findall(r"[A-Za-z0-9]", cleaned.lower()))) < 4:
            raise WardVaultError("INVALID_REASON", "Break-glass reason lacks meaningful clinical detail")

        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise WardVaultError("INVALID_TTL", "TTL must be a strict integer")
        if ttl_seconds < MIN_TTL_SECONDS or ttl_seconds > MAX_TTL_SECONDS:
            raise WardVaultError(
                "INVALID_TTL",
                f"TTL must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS} seconds",
            )

        self._expire_stale(actor_id=actor_id)
        active = [g for g in self.db.list_break_glass(actor_id=actor_id) if g["status"] == "active"]
        if len(active) >= MAX_ACTIVE_GRANTS_PER_ACTOR:
            raise WardVaultError(
                "BREAK_GLASS_LIMIT_EXCEEDED",
                f"Actor may hold at most {MAX_ACTIVE_GRANTS_PER_ACTOR} active break-glass grants",
            )

        now = float(self.clock())
        grant_id = f"BG-{uuid.uuid4().hex[:10].upper()}"
        safe_reason = redact_text(cleaned)
        record = {
            "grant_id": grant_id,
            "actor_id": actor_id,
            "patient_id": patient_id,
            "reason": safe_reason,
            "created_at": now,
            "expires_at": now + float(ttl_seconds),
            "status": "active",
            "revoked_at": None,
        }
        self.db.insert_break_glass(record)
        role, dept = self._actor_meta(actor_id)
        self.audit.append(
            event_type="BREAK_GLASS_GRANTED",
            actor_id=actor_id,
            role=role,
            department=dept,
            patient_id=patient_id,
            action="break_glass:request",
            decision="ALLOW",
            reason_code="BREAK_GLASS_GRANTED",
            severity="CRITICAL",
            details={"grant_id": grant_id, "ttl_seconds": ttl_seconds, "reason": safe_reason},
        )
        return record

    def find_valid_grant(self, actor_id: str, patient_id: str) -> dict | None:
        self._expire_stale(actor_id=actor_id, patient_id=patient_id)
        now = float(self.clock())
        for g in self.db.list_break_glass(actor_id=actor_id, patient_id=patient_id):
            if g["status"] == "active" and now < float(g["expires_at"]):
                return g
        return None

    def revoke(self, grant_id: str, actor_id: str, reason: str = "") -> dict | None:
        existing = self.db.get_break_glass(grant_id)
        if existing is None:
            return None
        now = float(self.clock())
        self.db.update_break_glass_status(grant_id, "revoked", revoked_at=now)
        role, dept = self._actor_meta(actor_id)
        self.audit.append(
            event_type="BREAK_GLASS_REVOKED",
            actor_id=actor_id,
            role=role,
            department=dept,
            patient_id=existing["patient_id"],
            action="break_glass:revoke",
            decision="ALLOW",
            reason_code="BREAK_GLASS_REVOKED",
            severity="CRITICAL",
            details={"grant_id": grant_id, "reason": redact_text(reason or "Emergency ended")},
        )
        return self.db.get_break_glass(grant_id)

    def summarize_counts(self) -> dict[str, int]:
        self._expire_stale()
        rows = self.db.list_break_glass()
        counts = {"active": 0, "expired": 0, "revoked": 0, "total": len(rows)}
        for r in rows:
            st = r["status"]
            if st in counts:
                counts[st] += 1
        return counts
