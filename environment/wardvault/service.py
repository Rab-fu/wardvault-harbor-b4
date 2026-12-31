"""Unified WardVault EMR service facade."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLedger
from .break_glass import BreakGlassManager
from .db import WardVaultDB
from .export import safe_write_export
from .models import Decision, PatientRecord, StaffMember, WardVaultError
from .policy import evaluate_access
from .redact import redact_value
from .seed import build_seed_orders, build_seed_patients, build_seed_staff


class WardVaultService:
    """Facade coordinating DB, ABAC policy, break-glass, audit, redaction, and export."""

    def __init__(
        self,
        data_dir: str | Path,
        export_root: str | Path | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.export_root = Path(export_root) if export_root is not None else (self.data_dir / "exports")
        self.export_root.mkdir(parents=True, exist_ok=True)
        self.clock = clock or time.time
        self.db = WardVaultDB(self.data_dir / "wardvault.db")
        self.audit = AuditLedger(self.data_dir / "audit")
        self.break_glass = BreakGlassManager(self.db, self.audit, clock=self.clock)

    def close(self) -> None:
        self.db.close()

    def seed_defaults(self) -> dict[str, int]:
        staff_added = 0
        for row in build_seed_staff():
            if not self.db.get_staff(row["staff_id"]):
                self.db.insert_staff(row)
                staff_added += 1
        patients_added = 0
        for row in build_seed_patients():
            if not self.db.get_patient(row["patient_id"]):
                self.db.insert_patient(row)
                patients_added += 1
        orders_added = 0
        for row in build_seed_orders():
            if not self.db.get_order(row["order_id"]):
                self.db.insert_order(row)
                orders_added += 1
        return {"staff": staff_added, "patients": patients_added, "orders": orders_added}

    def _get_actor(self, actor_id: str) -> StaffMember | None:
        return self.db.get_staff(actor_id)

    def _authorize(
        self,
        actor_id: str,
        action: str,
        patient: PatientRecord | None = None,
    ) -> tuple[StaffMember | None, Decision]:
        actor = self._get_actor(actor_id)
        bg_grant_id: str | None = None
        if actor is not None and actor.active and patient is not None:
            valid = self.break_glass.find_valid_grant(actor_id, patient.patient_id)
            if valid:
                bg_grant_id = valid["grant_id"]
        decision = evaluate_access(actor, action, patient, break_glass_grant_id=bg_grant_id)
        self.audit.append(
            event_type="ACCESS_DECISION",
            actor_id=actor_id,
            role=actor.role if actor else "unknown",
            department=actor.department if actor else "unknown",
            patient_id=patient.patient_id if patient else None,
            action=action,
            decision="ALLOW" if decision.allowed else "DENY",
            reason_code=decision.reason_code,
            severity="CRITICAL" if (decision.allowed and decision.break_glass_grant_id) else ("WARNING" if not decision.allowed else "INFO"),
            details={
                "message": decision.message,
                "break_glass_grant_id": decision.break_glass_grant_id,
            },
        )
        if decision.allowed and decision.break_glass_grant_id:
            self.audit.append(
                event_type="BREAK_GLASS_USED",
                actor_id=actor_id,
                role=actor.role if actor else "unknown",
                department=actor.department if actor else "unknown",
                patient_id=patient.patient_id if patient else None,
                action=action,
                decision="ALLOW",
                reason_code="BREAK_GLASS_ACTIVE",
                severity="CRITICAL",
                details={"grant_id": decision.break_glass_grant_id},
            )
        return actor, decision

    def check_access(self, actor_id: str, action: str, patient_id: str | None = None) -> Decision:
        patient = self.db.get_patient(patient_id) if patient_id else None
        if patient_id is not None and patient is None:
            raise WardVaultError("NOT_FOUND", f"Patient not found: {patient_id}")
        _, decision = self._authorize(actor_id, action, patient)
        return decision

    def read_patient(self, actor_id: str, patient_id: str) -> dict[str, Any]:
        patient = self.db.get_patient(patient_id)
        if not patient:
            raise WardVaultError("NOT_FOUND", f"Patient not found: {patient_id}")
        _, decision = self._authorize(actor_id, "patient:read", patient)
        if not decision.allowed:
            raise WardVaultError(decision.reason_code, decision.message)
        return {
            "patient_id": patient.patient_id,
            "mrn": patient.mrn,
            "full_name": patient.full_name,
            "department": patient.department,
            "attending_id": patient.attending_id,
            "status": patient.status,
            "vitals": patient.vitals,
            "diagnosis": patient.diagnosis,
            "raw_notes": patient.raw_notes,
            "consult_staff_ids": list(patient.consult_staff_ids),
            "access_grant_id": decision.break_glass_grant_id,
        }

    def read_vitals(self, actor_id: str, patient_id: str) -> dict[str, Any]:
        patient = self.db.get_patient(patient_id)
        if not patient:
            raise WardVaultError("NOT_FOUND", f"Patient not found: {patient_id}")
        _, decision = self._authorize(actor_id, "patient:read_vitals", patient)
        if not decision.allowed:
            raise WardVaultError(decision.reason_code, decision.message)
        return {
            "patient_id": patient.patient_id,
            "department": patient.department,
            "status": patient.status,
            "vitals": patient.vitals,
        }

    def write_clinical_note(self, actor_id: str, patient_id: str, note: str) -> dict[str, Any]:
        patient = self.db.get_patient(patient_id)
        if not patient:
            raise WardVaultError("NOT_FOUND", f"Patient not found: {patient_id}")
        _, decision = self._authorize(actor_id, "patient:write_note", patient)
        if not decision.allowed:
            raise WardVaultError(decision.reason_code, decision.message)
        self.db.update_patient_notes(patient_id, note)
        return {"patient_id": patient_id, "updated": True}

    def read_orders(self, actor_id: str, patient_id: str) -> list[dict[str, Any]]:
        patient = self.db.get_patient(patient_id)
        if not patient:
            raise WardVaultError("NOT_FOUND", f"Patient not found: {patient_id}")
        _, decision = self._authorize(actor_id, "order:read", patient)
        if not decision.allowed:
            raise WardVaultError(decision.reason_code, decision.message)
        return [
            {
                "order_id": o.order_id,
                "patient_id": o.patient_id,
                "author_id": o.author_id,
                "order_type": o.order_type,
                "medication": o.medication,
                "dosage": o.dosage,
                "status": o.status,
                "pinned": o.pinned,
                "revision": o.revision,
            }
            for o in self.db.list_orders(patient_id)
        ]

    def write_prescription(self, actor_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        pid = payload.get("patient_id")
        if not isinstance(pid, str) or not pid.strip():
            raise WardVaultError("INVALID_SCHEMA", "Missing patient_id")
        patient = self.db.get_patient(pid)
        if not patient:
            raise WardVaultError("NOT_FOUND", f"Patient not found: {pid}")
        _, decision = self._authorize(actor_id, "order:write_rx", patient)
        if not decision.allowed:
            raise WardVaultError(decision.reason_code, decision.message)
        order_data = dict(payload)
        order_data["author_id"] = actor_id
        order = self.db.insert_order(order_data)
        return {
            "order_id": order.order_id,
            "patient_id": order.patient_id,
            "author_id": order.author_id,
            "medication": order.medication,
            "dosage": order.dosage,
            "status": order.status,
            "pinned": order.pinned,
            "revision": order.revision,
        }

    def dispense_order(self, actor_id: str, order_id: str) -> dict[str, Any]:
        order = self.db.get_order(order_id)
        if not order:
            raise WardVaultError("NOT_FOUND", f"Order not found: {order_id}")
        patient = self.db.get_patient(order.patient_id)
        _, decision = self._authorize(actor_id, "order:dispense", patient)
        if not decision.allowed:
            raise WardVaultError(decision.reason_code, decision.message)
        updated = self.db.update_order_status(order_id, "dispensed")
        return {"order_id": updated.order_id, "status": updated.status, "revision": updated.revision}

    def request_break_glass(
        self,
        actor_id: str,
        patient_id: str,
        reason: str,
        ttl_seconds: int = 900,
    ) -> dict[str, Any]:
        actor = self._get_actor(actor_id)
        if actor is None or not actor.active:
            raise WardVaultError("DEFAULT_DENY", "Actor missing or inactive")
        patient = self.db.get_patient(patient_id)
        if not patient:
            raise WardVaultError("NOT_FOUND", f"Patient not found: {patient_id}")
        return self.break_glass.grant(actor_id, patient_id, reason, ttl_seconds=ttl_seconds)

    def revoke_break_glass(self, actor_id: str, grant_id: str, reason: str = "Emergency ended") -> dict[str, Any]:
        actor = self._get_actor(actor_id)
        if actor is None or not actor.active:
            raise WardVaultError("DEFAULT_DENY", "Actor missing or inactive")
        rec = self.break_glass.revoke(grant_id, actor_id, reason=reason)
        if rec is None:
            raise WardVaultError("NOT_FOUND", f"Break-glass grant not found: {grant_id}")
        return rec

    def export_summary(self, actor_id: str, relative_path: str) -> dict[str, Any]:
        actor = self._get_actor(actor_id)
        _, decision = self._authorize(actor_id, "export:summary", None)
        if not decision.allowed:
            raise WardVaultError(decision.reason_code, decision.message)
        patients = self.db.list_patients()
        extra_names = [p.full_name for p in patients]
        raw_rows = [
            {
                "patient_id": p.patient_id,
                "mrn": p.mrn,
                "full_name": p.full_name,
                "department": p.department,
                "status": p.status,
                "phone": p.phone,
                "email": p.email,
                "id_number": p.id_number,
                "card_number": p.card_number,
                "address": p.address,
                "diagnosis": p.diagnosis,
                "raw_notes": p.raw_notes,
            }
            for p in patients
        ]
        # Hardened implementations redact every field and strip raw_notes.
        safe_rows = redact_value(raw_rows, extra_names=extra_names)
        payload = {
            "generated_at": round(float(self.clock()), 3),
            "generated_by": actor_id,
            "patient_count": len(safe_rows),
            "patients": safe_rows,
        }
        try:
            out_path = safe_write_export(self.export_root, relative_path, payload)
        except WardVaultError as exc:
            self.audit.append(
                event_type="EXPORT_BLOCKED",
                actor_id=actor_id,
                role=actor.role if actor else "unknown",
                department=actor.department if actor else "unknown",
                patient_id=None,
                action="export:summary",
                decision="DENY",
                reason_code=exc.code,
                severity="CRITICAL",
                details={"relative_path": str(relative_path)[:160]},
            )
            raise
        self.audit.append(
            event_type="EXPORT_COMPLETED",
            actor_id=actor_id,
            role=actor.role if actor else "unknown",
            department=actor.department if actor else "unknown",
            patient_id=None,
            action="export:summary",
            decision="ALLOW",
            reason_code="EXPORT_OK",
            severity="INFO",
            details={"relative_path": str(relative_path)[:160], "patient_count": len(safe_rows)},
        )
        return {"path": str(out_path), "patient_count": len(safe_rows)}

    def verify_audit(self) -> dict[str, Any]:
        return self.audit.verify_audit()

    def compliance_report(self) -> dict[str, Any]:
        audit_status = self.audit.verify_audit()
        entries = self.audit.read_entries()
        denied = sum(1 for e in entries if e.get("decision") == "DENY")
        exports_ok = sum(1 for e in entries if e.get("event_type") == "EXPORT_COMPLETED")
        exports_blocked = sum(1 for e in entries if e.get("event_type") == "EXPORT_BLOCKED")
        bg_counts = self.break_glass.summarize_counts()
        return {
            "audit_integrity": audit_status,
            "total_audit_entries": len(entries),
            "denied_events": denied,
            "exports_completed": exports_ok,
            "exports_blocked": exports_blocked,
            "break_glass": bg_counts,
        }
