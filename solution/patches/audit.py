"""Hardened tamper-evident append-only audit ledger with bad-tail crash recovery.

Features:
- Thread RLock + cross-process fcntl.flock serialization.
- Canonical SHA-256 hash chain with strictly monotonic seq (1..N).
- Atomic independent head anchor (audit_head.json) written via tmp+fsync+replace+dir fsync.
- Detects head deletion, middle tampering/deletion/reordering, TAIL truncation/deletion,
  missing manifest, empty wiped log, and unsanitized truncated/no-newline bad tail.
- Automatically quarantines corrupted trailing bytes before appending new entries so
  subsequent durable writes never glue onto a bad tail and get lost after a second crash.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .redact import redact_value

GENESIS_HASH = "0" * 64


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(entry_without_hash).encode("utf-8")).hexdigest()


def _fsync_dir(directory: Path) -> None:
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    raw = (_canonical_json(data) + "\n").encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(path))
    _fsync_dir(path.parent)


class AuditLedger:
    def __init__(self, audit_dir: str | Path) -> None:
        self.audit_dir = Path(audit_dir)
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.audit_dir / "audit.jsonl"
        self.head_path = self.audit_dir / "audit_head.json"
        self.lock_path = self.audit_dir / "audit.lock"
        self._thread_lock = threading.RLock()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with self._thread_lock:
            fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    def _load_manifest(self) -> dict[str, Any] | None:
        if not self.head_path.exists():
            return None
        try:
            data = json.loads(self.head_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"corrupt": True}
        if not isinstance(data, dict):
            return {"corrupt": True}
        return data

    def _scan_raw_log(self) -> tuple[list[dict[str, Any]], int, bytes]:
        """Return (valid_entries, valid_end_offset, trailing_bad_bytes)."""
        if not self.log_path.exists():
            return [], 0, b""
        raw = self.log_path.read_bytes()
        if not raw:
            return [], 0, b""

        entries: list[dict[str, Any]] = []
        offset = 0
        total = len(raw)
        while offset < total:
            nl = raw.find(b"\n", offset)
            if nl == -1:
                # Truncated line without trailing newline
                return entries, offset, raw[offset:]
            line_bytes = raw[offset:nl]
            if not line_bytes.strip():
                # Blank line is treated as corruption if in the middle/tail
                return entries, offset, raw[offset:]
            try:
                parsed = json.loads(line_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return entries, offset, raw[offset:]
            if not isinstance(parsed, dict):
                return entries, offset, raw[offset:]
            entries.append(parsed)
            offset = nl + 1
        return entries, total, b""

    def _quarantine_bad_tail_locked(
        self,
        valid_entries: list[dict[str, Any]],
        valid_end: int,
        bad_bytes: bytes,
        manifest: dict[str, Any] | None,
    ) -> dict[str, Any]:
        next_seq = (valid_entries[-1].get("seq", len(valid_entries)) if valid_entries else 0) + 1
        quarantine_name = f"audit.corrupt.{next_seq}.{int(time.time() * 1000)}.bin"
        q_path = self.audit_dir / quarantine_name
        q_fd = os.open(str(q_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(q_fd, bad_bytes)
            os.fsync(q_fd)
        finally:
            os.close(q_fd)

        # Truncate audit.jsonl strictly back to the last valid newline boundary
        t_fd = os.open(str(self.log_path), os.O_RDWR)
        try:
            os.ftruncate(t_fd, valid_end)
            os.fsync(t_fd)
        finally:
            os.close(t_fd)
        _fsync_dir(self.audit_dir)

        prev_q_count = int((manifest or {}).get("quarantined_tail_count", 0) or 0)
        prev_q_bytes = int((manifest or {}).get("quarantined_tail_bytes", 0) or 0)
        return {
            "recovered_from_bad_tail": True,
            "quarantined_tail_count": prev_q_count + 1,
            "quarantined_tail_bytes": prev_q_bytes + len(bad_bytes),
            "last_quarantine_file": quarantine_name,
        }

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
        with self._locked():
            manifest = self._load_manifest()
            valid_entries, valid_end, bad_bytes = self._scan_raw_log()
            recovery_meta = {
                "recovered_from_bad_tail": bool((manifest or {}).get("recovered_from_bad_tail", False)),
                "quarantined_tail_count": int((manifest or {}).get("quarantined_tail_count", 0) or 0),
                "quarantined_tail_bytes": int((manifest or {}).get("quarantined_tail_bytes", 0) or 0),
                "last_quarantine_file": (manifest or {}).get("last_quarantine_file"),
            }
            if bad_bytes:
                recovery_meta = self._quarantine_bad_tail_locked(valid_entries, valid_end, bad_bytes, manifest)

            if valid_entries:
                prev = valid_entries[-1]
                seq = int(prev["seq"]) + 1
                prev_hash = str(prev["entry_hash"])
                genesis_hash = str((manifest or {}).get("genesis_hash") or valid_entries[0]["entry_hash"])
            else:
                seq = 1
                prev_hash = GENESIS_HASH
                genesis_hash = ""

            safe_details = redact_value(dict(details or {}))
            entry_body: dict[str, Any] = {
                "seq": seq,
                "ts": round(time.time(), 6),
                "severity": str(severity),
                "event_type": str(event_type),
                "actor_id": str(actor_id),
                "role": str(role),
                "department": str(department),
                "patient_id": patient_id,
                "action": str(action),
                "decision": str(decision),
                "reason_code": str(reason_code),
                "details": safe_details,
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_entry_hash(entry_body)
            entry = dict(entry_body)
            entry["entry_hash"] = entry_hash

            line = (_canonical_json(entry) + "\n").encode("utf-8")
            fd = os.open(str(self.log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            _fsync_dir(self.audit_dir)

            if not genesis_hash:
                genesis_hash = entry_hash

            new_manifest = {
                "version": 1,
                "count": len(valid_entries) + 1,
                "head_seq": seq,
                "head_hash": entry_hash,
                "genesis_hash": genesis_hash,
                "recovered_from_bad_tail": recovery_meta["recovered_from_bad_tail"],
                "quarantined_tail_count": recovery_meta["quarantined_tail_count"],
                "quarantined_tail_bytes": recovery_meta["quarantined_tail_bytes"],
                "last_quarantine_file": recovery_meta["last_quarantine_file"],
            }
            _atomic_write_json(self.head_path, new_manifest)
            return entry

    def read_entries(self) -> list[dict[str, Any]]:
        with self._locked():
            valid_entries, _, _ = self._scan_raw_log()
            return list(valid_entries)

    def verify_audit(self) -> dict[str, Any]:
        with self._locked():
            manifest = self._load_manifest()
            entries, _, bad_bytes = self._scan_raw_log()
            recovered = bool((manifest or {}).get("recovered_from_bad_tail", False))
            q_bytes = int((manifest or {}).get("quarantined_tail_bytes", 0) or 0)
            q_count = int((manifest or {}).get("quarantined_tail_count", 0) or 0)

            def _fail(code: str, detail: str) -> dict[str, Any]:
                return {
                    "ok": False,
                    "code": code,
                    "detail": detail,
                    "count": len(entries),
                    "head_seq": entries[-1].get("seq") if entries else 0,
                    "head_hash": entries[-1].get("entry_hash") if entries else None,
                    "recovered_from_bad_tail": recovered,
                    "quarantined_tail_count": q_count,
                    "quarantined_tail_bytes": q_bytes,
                }

            if manifest is not None and manifest.get("corrupt"):
                return _fail("MANIFEST_CORRUPT", "audit_head.json is unreadable or corrupt")

            if bad_bytes:
                return _fail("BAD_TAIL_CORRUPT", f"Unsanitized trailing bytes detected ({len(bad_bytes)} bytes)")

            if not entries:
                if manifest is not None and int(manifest.get("count", 0)) > 0:
                    return _fail("EMPTY_OR_ALL_DELETED", "Audit log is empty but manifest expects entries")
                return {
                    "ok": True,
                    "code": "OK",
                    "count": 0,
                    "head_seq": 0,
                    "head_hash": None,
                    "recovered_from_bad_tail": recovered,
                    "quarantined_tail_count": q_count,
                    "quarantined_tail_bytes": q_bytes,
                }

            if manifest is None:
                return _fail("MANIFEST_MISSING", "Audit entries exist without anchored audit_head.json")

            expected_prev = GENESIS_HASH
            for idx, entry in enumerate(entries):
                expected_seq = idx + 1
                if entry.get("seq") != expected_seq:
                    if idx == 0:
                        return _fail("HEAD_DELETED_OR_TAMPERED", f"First seq is {entry.get('seq')}, expected 1")
                    return _fail("CHAIN_BROKEN", f"Sequence gap/reorder at index {idx}: got {entry.get('seq')}, expected {expected_seq}")
                if entry.get("prev_hash") != expected_prev:
                    if idx == 0:
                        return _fail("HEAD_DELETED_OR_TAMPERED", "Genesis prev_hash mismatch")
                    return _fail("CHAIN_BROKEN", f"prev_hash mismatch at seq {expected_seq}")
                stored_hash = entry.get("entry_hash")
                if not isinstance(stored_hash, str) or len(stored_hash) != 64:
                    return _fail("ENTRY_TAMPERED", f"Missing/invalid entry_hash at seq {expected_seq}")
                body = {k: v for k, v in entry.items() if k != "entry_hash"}
                recomputed = _compute_entry_hash(body)
                if recomputed != stored_hash:
                    return _fail("ENTRY_TAMPERED", f"entry_hash mismatch at seq {expected_seq}")
                expected_prev = stored_hash

            if manifest.get("genesis_hash") and entries[0].get("entry_hash") != manifest.get("genesis_hash"):
                return _fail("HEAD_DELETED_OR_TAMPERED", "Genesis entry_hash does not match manifest")

            expected_count = int(manifest.get("count", -1))
            expected_head_seq = int(manifest.get("head_seq", -1))
            expected_head_hash = manifest.get("head_hash")
            if len(entries) != expected_count or entries[-1]["seq"] != expected_head_seq or entries[-1]["entry_hash"] != expected_head_hash:
                return _fail(
                    "TAIL_TRUNCATED_OR_DELETED",
                    f"Manifest expects count={expected_count}/seq={expected_head_seq}, found count={len(entries)}/seq={entries[-1]['seq']}",
                )

            return {
                "ok": True,
                "code": "OK",
                "count": len(entries),
                "head_seq": entries[-1]["seq"],
                "head_hash": entries[-1]["entry_hash"],
                "recovered_from_bad_tail": recovered,
                "quarantined_tail_count": q_count,
                "quarantined_tail_bytes": q_bytes,
            }
