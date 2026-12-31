"""Baseline break-glass override manager (intentionally vulnerable).

Defects in baseline:
- Accepts empty or trivial clinical justification.
- Does not validate TTL bounds or reject booleans/strings.
- Never checks or transitions expired grants.
- Ignores per-actor active grant caps and skips patient-scope isolation.
"""

from __future__ import annotations

import time
import uuid
from typing import Callable

from .audit import AuditLedger
from .db import WardVaultDB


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

    def grant(
        self,
        actor_id: str,
        patient_id: str,
        reason: str,
        ttl_seconds: int = 900,
    ) -> dict:
        now = float(self.clock())
        grant_id = f"BG-{uuid.uuid4().hex[:10].upper()}"
        record = {
            "grant_id": grant_id,
            "actor_id": actor_id,
            "patient_id": patient_id,
            "reason": str(reason or ""),
            "created_at": now,
            "expires_at": now + float(ttl_seconds),
            "status": "active",
            "revoked_at": None,
        }
        self.db.insert_break_glass(record)
        return record

    def find_valid_grant(self, actor_id: str, patient_id: str) -> dict | None:
        # BUG: ignores patient scope and expiration!
        grants = self.db.list_break_glass(actor_id=actor_id)
        for g in grants:
            if g["status"] == "active":
                return g
        return None

    def revoke(self, grant_id: str, actor_id: str, reason: str = "") -> dict | None:
        now = float(self.clock())
        self.db.update_break_glass_status(grant_id, "revoked", revoked_at=now)
        return self.db.get_break_glass(grant_id)

    def summarize_counts(self) -> dict[str, int]:
        rows = self.db.list_break_glass()
        counts = {"active": 0, "expired": 0, "revoked": 0, "total": len(rows)}
        for r in rows:
            st = r["status"]
            if st in counts:
                counts[st] += 1
        return counts
