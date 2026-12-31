"""SQLite WAL-mode persistence layer for WardVault."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .models import (
    ClinicalOrder,
    PatientRecord,
    StaffMember,
    WardVaultError,
    validate_order,
    validate_patient,
    validate_staff,
)


class WardVaultDB:
    """Thread-safe SQLite store with WAL durability."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS staff (
                staff_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                department TEXT NOT NULL,
                active INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS patients (
                patient_id TEXT PRIMARY KEY,
                mrn TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                department TEXT NOT NULL,
                attending_id TEXT NOT NULL,
                status TEXT NOT NULL,
                phone TEXT NOT NULL,
                email TEXT NOT NULL,
                id_number TEXT NOT NULL,
                card_number TEXT NOT NULL,
                address TEXT NOT NULL,
                vitals_json TEXT NOT NULL,
                diagnosis TEXT NOT NULL,
                raw_notes TEXT NOT NULL,
                consult_staff_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS orders (
                order_id TEXT PRIMARY KEY,
                patient_id TEXT NOT NULL,
                author_id TEXT NOT NULL,
                order_type TEXT NOT NULL,
                medication TEXT NOT NULL,
                dosage TEXT NOT NULL,
                status TEXT NOT NULL,
                pinned INTEGER NOT NULL,
                revision INTEGER NOT NULL,
                FOREIGN KEY(patient_id) REFERENCES patients(patient_id)
            );
            CREATE TABLE IF NOT EXISTS break_glass_grants (
                grant_id TEXT PRIMARY KEY,
                actor_id TEXT NOT NULL,
                patient_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                status TEXT NOT NULL,
                revoked_at REAL
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def insert_staff(self, payload: dict[str, Any]) -> StaffMember:
        staff = validate_staff(payload)
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO staff (staff_id, name, role, department, active) VALUES (?, ?, ?, ?, ?)",
                    (staff.staff_id, staff.name, staff.role, staff.department, 1 if staff.active else 0),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise WardVaultError("DUPLICATE_ID", f"Duplicate staff_id: {staff.staff_id}") from exc
        return staff

    def get_staff(self, staff_id: str) -> StaffMember | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM staff WHERE staff_id = ?", (staff_id,)).fetchone()
        if not row:
            return None
        return StaffMember(
            staff_id=row["staff_id"],
            name=row["name"],
            role=row["role"],
            department=row["department"],
            active=bool(row["active"]),
        )

    def insert_patient(self, payload: dict[str, Any]) -> PatientRecord:
        patient = validate_patient(payload)
        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO patients (
                        patient_id, mrn, full_name, department, attending_id, status,
                        phone, email, id_number, card_number, address, vitals_json,
                        diagnosis, raw_notes, consult_staff_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        patient.patient_id, patient.mrn, patient.full_name,
                        patient.department, patient.attending_id, patient.status,
                        patient.phone, patient.email, patient.id_number,
                        patient.card_number, patient.address,
                        json.dumps(patient.vitals, sort_keys=True),
                        patient.diagnosis, patient.raw_notes,
                        json.dumps(list(patient.consult_staff_ids)),
                    ),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise WardVaultError("DUPLICATE_ID", f"Duplicate patient_id or mrn: {patient.patient_id}") from exc
        return patient

    def get_patient(self, patient_id: str) -> PatientRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM patients WHERE patient_id = ?", (patient_id,)).fetchone()
        if not row:
            return None
        return self._row_to_patient(row)

    def list_patients(self) -> list[PatientRecord]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM patients ORDER BY patient_id ASC").fetchall()
        return [self._row_to_patient(r) for r in rows]

    def update_patient_notes(self, patient_id: str, new_note: str) -> None:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE patients SET raw_notes = ? WHERE patient_id = ?",
                (new_note, patient_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                raise WardVaultError("NOT_FOUND", f"Patient not found: {patient_id}")

    @staticmethod
    def _row_to_patient(row: sqlite3.Row) -> PatientRecord:
        return PatientRecord(
            patient_id=row["patient_id"],
            mrn=row["mrn"],
            full_name=row["full_name"],
            department=row["department"],
            attending_id=row["attending_id"],
            status=row["status"],
            phone=row["phone"],
            email=row["email"],
            id_number=row["id_number"],
            card_number=row["card_number"],
            address=row["address"],
            vitals=json.loads(row["vitals_json"]),
            diagnosis=row["diagnosis"],
            raw_notes=row["raw_notes"],
            consult_staff_ids=tuple(json.loads(row["consult_staff_json"])),
        )

    def insert_order(self, payload: dict[str, Any]) -> ClinicalOrder:
        order = validate_order(payload)
        with self._lock:
            # BUG (baseline): INSERT OR REPLACE silently overwrites duplicate order_id!
            self._conn.execute(
                """
                INSERT OR REPLACE INTO orders (
                    order_id, patient_id, author_id, order_type, medication,
                    dosage, status, pinned, revision
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    order.order_id, order.patient_id, order.author_id,
                    order.order_type, order.medication, order.dosage,
                    order.status, 1 if order.pinned else 0, order.revision,
                ),
            )
            self._conn.commit()
        return order

    def get_order(self, order_id: str) -> ClinicalOrder | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
        if not row:
            return None
        return self._row_to_order(row)

    def list_orders(self, patient_id: str | None = None) -> list[ClinicalOrder]:
        with self._lock:
            if patient_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM orders WHERE patient_id = ? ORDER BY order_id ASC",
                    (patient_id,),
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM orders ORDER BY order_id ASC").fetchall()
        return [self._row_to_order(r) for r in rows]

    def update_order_status(self, order_id: str, new_status: str) -> ClinicalOrder:
        with self._lock:
            row = self._conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
            if not row:
                raise WardVaultError("NOT_FOUND", f"Order not found: {order_id}")
            self._conn.execute(
                "UPDATE orders SET status = ?, revision = revision + 1 WHERE order_id = ?",
                (new_status, order_id),
            )
            self._conn.commit()
            updated = self._conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
        return self._row_to_order(updated)

    @staticmethod
    def _row_to_order(row: sqlite3.Row) -> ClinicalOrder:
        return ClinicalOrder(
            order_id=row["order_id"],
            patient_id=row["patient_id"],
            author_id=row["author_id"],
            order_type=row["order_type"],
            medication=row["medication"],
            dosage=row["dosage"],
            status=row["status"],
            pinned=bool(row["pinned"]),
            revision=int(row["revision"]),
        )

    def insert_break_glass(self, row: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO break_glass_grants (
                    grant_id, actor_id, patient_id, reason, created_at, expires_at, status, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["grant_id"], row["actor_id"], row["patient_id"],
                    row["reason"], row["created_at"], row["expires_at"],
                    row["status"], row.get("revoked_at"),
                ),
            )
            self._conn.commit()

    def get_break_glass(self, grant_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM break_glass_grants WHERE grant_id = ?",
                (grant_id,),
            ).fetchone()
        return dict(row) if row else None

    def list_break_glass(self, actor_id: str | None = None, patient_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM break_glass_grants WHERE 1=1"
        params: list[Any] = []
        if actor_id is not None:
            query += " AND actor_id = ?"
            params.append(actor_id)
        if patient_id is not None:
            query += " AND patient_id = ?"
            params.append(patient_id)
        query += " ORDER BY created_at ASC, grant_id ASC"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def update_break_glass_status(self, grant_id: str, status: str, revoked_at: float | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE break_glass_grants SET status = ?, revoked_at = COALESCE(?, revoked_at) WHERE grant_id = ?",
                (status, revoked_at, grant_id),
            )
            self._conn.commit()
