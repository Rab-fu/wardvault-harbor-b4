"""Strict domain models and error definitions for WardVault.

NOTE: Baseline intentionally performs permissive coercion on several fields
(e.g., accepting stringified booleans) and skips strict duplicate checks in
some call paths. Hardening must enforce strict primitive types.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


DEPARTMENTS = frozenset({"CARD", "ONCO", "ER", "PEDS", "ICU"})
ROLES = frozenset({"attending", "resident", "nurse", "pharmacist", "admin"})
PATIENT_STATUSES = frozenset({"admitted", "discharged", "outpatient"})
ACTIONS = frozenset({
    "patient:read",
    "patient:read_vitals",
    "patient:write_note",
    "order:read",
    "order:write_rx",
    "order:dispense",
    "export:summary",
    "audit:read",
    "audit:verify",
    "policy:manage",
    "break_glass:request",
    "break_glass:revoke",
})


class WardVaultError(Exception):
    """Typed domain error with machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason_code: str
    message: str = ""
    break_glass_grant_id: str | None = None


@dataclass(frozen=True)
class StaffMember:
    staff_id: str
    name: str
    role: str
    department: str
    active: bool = True


@dataclass(frozen=True)
class PatientRecord:
    patient_id: str
    mrn: str
    full_name: str
    department: str
    attending_id: str
    status: str
    phone: str
    email: str
    id_number: str
    card_number: str
    address: str
    vitals: dict[str, Any]
    diagnosis: str
    raw_notes: str
    consult_staff_ids: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ClinicalOrder:
    order_id: str
    patient_id: str
    author_id: str
    order_type: str  # "rx" | "lab" | "nursing"
    medication: str
    dosage: str
    status: str  # "active" | "dispensed" | "cancelled"
    pinned: bool = False
    revision: int = 1


# --- Baseline permissive validators (to be hardened) ---

def require_str(data: dict[str, Any], key: str, *, allow_empty: bool = False) -> str:
    if key not in data or data[key] is None:
        raise WardVaultError("INVALID_SCHEMA", f"Missing required string field: {key}")
    val = str(data[key])
    if not allow_empty and not val.strip():
        raise WardVaultError("INVALID_SCHEMA", f"Empty string field: {key}")
    return val


def require_bool(data: dict[str, Any], key: str) -> bool:
    if key not in data:
        raise WardVaultError("INVALID_SCHEMA", f"Missing required boolean field: {key}")
    # BUG (baseline): accepts string "false" and converts it to True!
    return bool(data[key])


def require_int(data: dict[str, Any], key: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if key not in data:
        raise WardVaultError("INVALID_SCHEMA", f"Missing required integer field: {key}")
    val = int(data[key])
    if minimum is not None and val < minimum:
        raise WardVaultError("INVALID_SCHEMA", f"Field {key} below minimum {minimum}")
    if maximum is not None and val > maximum:
        raise WardVaultError("INVALID_SCHEMA", f"Field {key} above maximum {maximum}")
    return val


def require_str_list(data: dict[str, Any], key: str) -> tuple[str, ...]:
    if key not in data or data[key] is None:
        return ()
    raw = data[key]
    if not isinstance(raw, (list, tuple)):
        raise WardVaultError("INVALID_SCHEMA", f"Field {key} must be a list of strings")
    return tuple(str(x) for x in raw)


def validate_staff(data: dict[str, Any]) -> StaffMember:
    role = require_str(data, "role")
    dept = require_str(data, "department")
    return StaffMember(
        staff_id=require_str(data, "staff_id"),
        name=require_str(data, "name"),
        role=role,
        department=dept,
        active=require_bool(data, "active") if "active" in data else True,
    )


def validate_patient(data: dict[str, Any]) -> PatientRecord:
    vitals = data.get("vitals")
    if not isinstance(vitals, dict):
        raise WardVaultError("INVALID_SCHEMA", "Field vitals must be a dict")
    return PatientRecord(
        patient_id=require_str(data, "patient_id"),
        mrn=require_str(data, "mrn"),
        full_name=require_str(data, "full_name"),
        department=require_str(data, "department"),
        attending_id=require_str(data, "attending_id"),
        status=require_str(data, "status"),
        phone=require_str(data, "phone"),
        email=require_str(data, "email"),
        id_number=require_str(data, "id_number"),
        card_number=require_str(data, "card_number"),
        address=require_str(data, "address"),
        vitals=dict(vitals),
        diagnosis=require_str(data, "diagnosis"),
        raw_notes=require_str(data, "raw_notes", allow_empty=True),
        consult_staff_ids=require_str_list(data, "consult_staff_ids"),
    )


def validate_order(data: dict[str, Any]) -> ClinicalOrder:
    return ClinicalOrder(
        order_id=require_str(data, "order_id"),
        patient_id=require_str(data, "patient_id"),
        author_id=require_str(data, "author_id"),
        order_type=require_str(data, "order_type"),
        medication=require_str(data, "medication"),
        dosage=require_str(data, "dosage"),
        status=require_str(data, "status"),
        pinned=require_bool(data, "pinned") if "pinned" in data else False,
        revision=require_int(data, "revision", minimum=1) if "revision" in data else 1,
    )
