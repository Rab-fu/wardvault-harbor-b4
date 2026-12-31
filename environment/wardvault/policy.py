"""Baseline ABAC policy engine (intentionally vulnerable).

Defects in baseline:
- Default-allow fallback on unknown role/action or missing attributes.
- Missing cross-department isolation for clinicians.
- Allows nurses to write prescriptions (order:write_rx).
- Allows admins direct access to unmasked patient charts.
"""

from __future__ import annotations

from .models import Decision, PatientRecord, StaffMember


def evaluate_access(
    actor: StaffMember | None,
    action: str,
    patient: PatientRecord | None = None,
    break_glass_grant_id: str | None = None,
) -> Decision:
    if actor is None:
        return Decision(False, "ACTOR_MISSING", "Unknown staff member")
    # BUG: ignores actor.active, role boundaries, department scoping, and defaults to allow!
    if action in ("order:write_rx", "patient:read", "patient:read_vitals", "order:read", "patient:write_note"):
        return Decision(True, "BASELINE_ALLOW", "Permissive baseline policy", break_glass_grant_id)
    if action in ("audit:read", "audit:verify", "policy:manage", "export:summary", "order:dispense"):
        return Decision(True, "BASELINE_ALLOW", "Permissive baseline policy")
    return Decision(True, "DEFAULT_ALLOW", "Fallback allow in baseline")
