"""Hardened ABAC policy engine enforcing strict least-privilege default-deny."""

from __future__ import annotations

from .models import ACTIONS, DEPARTMENTS, ROLES, Decision, PatientRecord, StaffMember


_PHYSICIAN_ROLES = frozenset({"attending", "resident"})
_CLINICAL_READ_ACTIONS = frozenset({"patient:read", "patient:read_vitals", "order:read"})
_CLINICAL_WRITE_ACTIONS = frozenset({"patient:write_note", "order:write_rx"})
_ADMIN_ACTIONS = frozenset({"audit:read", "audit:verify", "policy:manage", "export:summary"})


def evaluate_access(
    actor: StaffMember | None,
    action: str,
    patient: PatientRecord | None = None,
    break_glass_grant_id: str | None = None,
) -> Decision:
    if actor is None:
        return Decision(False, "DEFAULT_DENY", "Actor is missing")
    if not isinstance(actor.active, bool) or not actor.active:
        return Decision(False, "DEFAULT_DENY", "Actor account is inactive")
    if actor.role not in ROLES or actor.department not in DEPARTMENTS:
        return Decision(False, "DEFAULT_DENY", "Invalid role or department attribute")
    if not isinstance(action, str) or action not in ACTIONS:
        return Decision(False, "DEFAULT_DENY", f"Unknown action: {action}")

    # Break-glass override unlocks clinical read/write for the scoped patient
    if break_glass_grant_id and patient is not None and action in (_CLINICAL_READ_ACTIONS | _CLINICAL_WRITE_ACTIONS):
        if actor.role in _PHYSICIAN_ROLES or (actor.role == "admin" and action in _CLINICAL_READ_ACTIONS):
            return Decision(
                True,
                "BREAK_GLASS_ACTIVE",
                "Emergency break-glass grant authorized access",
                break_glass_grant_id=break_glass_grant_id,
            )

    if actor.role in _PHYSICIAN_ROLES:
        if action in ("break_glass:request", "break_glass:revoke"):
            return Decision(True, "ROLE_ALLOWED", "Physician may manage emergency break-glass")
        if patient is None:
            return Decision(False, "DEFAULT_DENY", "Patient context required")
        if patient.department not in DEPARTMENTS:
            return Decision(False, "DEFAULT_DENY", "Invalid patient department")

        is_assigned = patient.attending_id == actor.staff_id
        same_ward_active = patient.department == actor.department and patient.status == "admitted"
        is_consult = actor.staff_id in patient.consult_staff_ids

        if is_assigned or same_ward_active:
            if action in (_CLINICAL_READ_ACTIONS | _CLINICAL_WRITE_ACTIONS):
                return Decision(True, "WARD_OR_ATTENDING_ALLOWED", "Authorized by attending/department relationship")
        if is_consult and action in _CLINICAL_READ_ACTIONS:
            return Decision(True, "CONSULT_READ_ALLOWED", "Authorized read-only by consult assignment")
        if is_consult and action in _CLINICAL_WRITE_ACTIONS:
            return Decision(False, "SCOPE_DENIED", "Consult assignment is read-only")
        if action in _ADMIN_ACTIONS or action == "order:dispense":
            return Decision(False, "ROLE_FORBIDDEN", f"Role {actor.role} cannot perform {action}")
        return Decision(False, "CROSS_DEPARTMENT_DENIED", "Access outside attending/department scope denied")

    if actor.role == "nurse":
        if action in ("patient:read_vitals", "order:read"):
            if patient is None:
                return Decision(False, "DEFAULT_DENY", "Patient context required")
            if patient.department == actor.department:
                return Decision(True, "NURSE_WARD_ALLOWED", "Nurse authorized for own department vitals/orders")
            return Decision(False, "CROSS_DEPARTMENT_DENIED", "Nurse cannot access another department")
        return Decision(False, "ROLE_FORBIDDEN", f"Nurse role is forbidden from action {action}")

    if actor.role == "pharmacist":
        if action in ("order:read", "order:dispense"):
            if patient is None:
                return Decision(False, "DEFAULT_DENY", "Patient context required")
            return Decision(True, "PHARMACIST_ORDER_ALLOWED", "Pharmacist authorized for order read/dispense")
        return Decision(False, "ROLE_FORBIDDEN", f"Pharmacist role is forbidden from action {action}")

    if actor.role == "admin":
        if action in _ADMIN_ACTIONS or action == "break_glass:revoke":
            return Decision(True, "ADMIN_COMPLIANCE_ALLOWED", "Admin authorized for compliance/audit action")
        return Decision(False, "ROLE_FORBIDDEN", f"Admin role requires break-glass or is forbidden from {action}")

    return Decision(False, "DEFAULT_DENY", "No matching allow rule")
