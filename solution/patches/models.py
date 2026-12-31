"""Hardened domain models and strict validators for WardVault."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


DEPARTMENTS = frozenset({"CARD", "ONCO", "ER", "PEDS", "ICU"})
ROLES = frozenset({"attending", "resident", "nurse", "pharmacist", "admin"})
PATIENT_STATUSES = frozenset({"admitted", "discharged", "outpatient"})
ORDER_TYPES = frozenset({"rx", "lab", "nursing"})
ORDER_STATUSES = frozenset({"active", "dispensed", "cancelled"})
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
    order_type: str
    medication: str
    dosage: str
    status: str
    pinned: bool = False
    revision: int = 1


def require_str(data: dict[str, Any], key: str, *, allow_empty: bool = False) -> str:
    if not isinstance(data, dict) or key not in data:
        raise WardVaultError("INVALID_SCHEMA", f"Missing required string field: {key}")
    val = data[key]
    if not isinstance(val, str):
        raise WardVaultError("INVALID_SCHEMA", f"Field {key} must be a string")
    if not allow_empty and not val.strip():
        raise WardVaultError("INVALID_SCHEMA", f"Field {key} cannot be empty")
    return val


def require_bool(data: dict[str, Any], key: str) -> bool:
    if not isinstance(data, dict) or key not in data:
        raise WardVaultError("INVALID_SCHEMA", f"Missing required boolean field: {key}")
    val = data[key]
    if not isinstance(val, bool):
        raise WardVaultError("INVALID_SCHEMA", f"Field {key} must be a strict boolean")
    return val


def require_int(data: dict[str, Any], key: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if not isinstance(data, dict) or key not in data:
        raise WardVaultError("INVALID_SCHEMA", f"Missing required integer field: {key}")
    val = data[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise WardVaultError("INVALID_SCHEMA", f"Field {key} must be a strict integer")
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
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise WardVaultError("INVALID_SCHEMA", f"Field {key} items must be non-empty strings")
        out.append(item)
    return tuple(out)


def validate_staff(data: dict[str, Any]) -> StaffMember:
    role = require_str(data, "role")
    if role not in ROLES:
        raise WardVaultError("INVALID_SCHEMA", f"Unknown role: {role}")
    dept = require_str(data, "department")
    if dept not in DEPARTMENTS:
        raise WardVaultError("INVALID_SCHEMA", f"Unknown department: {dept}")
    return StaffMember(
        staff_id=require_str(data, "staff_id"),
        name=require_str(data, "name"),
        role=role,
        department=dept,
        active=require_bool(data, "active") if "active" in data else True,
    )


def validate_patient(data: dict[str, Any]) -> PatientRecord:
    dept = require_str(data, "department")
    if dept not in DEPARTMENTS:
        raise WardVaultError("INVALID_SCHEMA", f"Unknown department: {dept}")
    status = require_str(data, "status")
    if status not in PATIENT_STATUSES:
        raise WardVaultError("INVALID_SCHEMA", f"Unknown patient status: {status}")
    vitals = data.get("vitals")
    if not isinstance(vitals, dict):
        raise WardVaultError("INVALID_SCHEMA", "Field vitals must be a dict")
    return PatientRecord(
        patient_id=require_str(data, "patient_id"),
        mrn=require_str(data, "mrn"),
        full_name=require_str(data, "full_name"),
        department=dept,
        attending_id=require_str(data, "attending_id"),
        status=status,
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
    order_type = require_str(data, "order_type")
    if order_type not in ORDER_TYPES:
        raise WardVaultError("INVALID_SCHEMA", f"Invalid order_type: {order_type}")
    status = require_str(data, "status")
    if status not in ORDER_STATUSES:
        raise WardVaultError("INVALID_SCHEMA", f"Invalid order status: {status}")
    return ClinicalOrder(
        order_id=require_str(data, "order_id"),
        patient_id=require_str(data, "patient_id"),
        author_id=require_str(data, "author_id"),
        order_type=order_type,
        medication=require_str(data, "medication"),
        dosage=require_str(data, "dosage"),
        status=status,
        pinned=require_bool(data, "pinned") if "pinned" in data else False,
        revision=require_int(data, "revision", minimum=1) if "revision" in data else 1,
    )
