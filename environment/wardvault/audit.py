"""Baseline audit ledger (intentionally vulnerable).

Defects in baseline:
- Plain JSONL without SHA-256 hash chain or monotonic sequence numbers.
- No anchored audit_head.json manifest for head/mid/tail truncation detection.
- No thread/process lock (drops or corrupts lines under concurrency).
- No bad-tail sanitization after truncated no-newline crash.
- verify_audit() blindly returns ok=True.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


class AuditLedger:
    def __init__(self, audit_dir: str | Path) -> None:
        self.audit_dir = Path(audit_dir)
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.audit_dir / "audit.jsonl"
        self.head_path = self.audit_dir / "audit_head.json"
        self.lock_path = self.audit_dir / "audit.lock"

    def append(
        self,
        *,
        event_type: str,
        actor_id: str,
        role: str,
        department: str,
        patient_id: str | None,
        action: str,
        decision: str,
        reason_code: str,
        severity: str = "INFO",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry = {
            "ts": round(time.time(), 6),
            "severity": severity,
            "event_type": event_type,
            "actor_id": actor_id,
            "role": role,
            "department": department,
            "patient_id": patient_id,
            "action": action,
            "decision": decision,
            "reason_code": reason_code,
            "details": dict(details or {}),
        }
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
        return entry

    def read_entries(self) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        rows: list[dict[str, Any]] = []
        for line in self.log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return rows

    def verify_audit(self) -> dict[str, Any]:
        # BUG (baseline): always claims valid without checking hash chain or manifest.
        entries = self.read_entries()
        return {
            "ok": True,
            "code": "OK",
            "count": len(entries),
            "head_seq": len(entries),
            "head_hash": None,
            "recovered_from_bad_tail": False,
            "quarantined_tail_bytes": 0,
        }
