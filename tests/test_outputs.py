"""Independent Harbor verifier tests for WardVault (#17200).

Covers:
1. Strict schema validation (reject stringified bool "false", bool-as-int, bad enums, duplicate IDs)
2. Least-privilege ABAC default-deny (unknown role/action, inactive user, cross-ward, consult read-only,
   nurse forbidden from Rx/notes/full chart/export, pharmacist dispense-only, admin no raw chart)
3. Break-glass emergency override (empty/placeholder reason rejected, strict TTL int & bounds,
   single-patient scope isolation, max 2 active grants, expiry transition + CRITICAL audit, revoke)
4. Tamper-evident audit ledger (SHA-256 chain, head deletion, middle tamper, middle delete,
   TAIL truncation/deletion, missing manifest, empty wiped log, 50-thread concurrency zero drops,
   no-newline bad-tail sanitization + REAL SIGKILL crash survival across two consecutive interruptions)
5. Mixed PII/PHI redaction (email + 18-char ID + 16-digit card + adjacent +86/11-digit phone + MRN,
   nested dicts/lists, exception messages, idempotency, raw_notes stripped from export)
6. TOCTOU-safe export confinement (../ traversal, absolute escape, NUL byte, symlink dir,
   dangling symlink leaf, REAL symlink-swap race hook between check and write -> PATH_ESCAPE,
   zero bytes created outside export_root)
7. Compliance report dynamic reconciliation & legitimate clinical rounds regression
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from wardvault import WardVaultError, WardVaultService
from wardvault.audit import AuditLedger
from wardvault.export import safe_write_export
from wardvault.models import StaffMember, validate_order
from wardvault.policy import evaluate_access
from wardvault.redact import redact_exception_text, redact_text, redact_value


def _mk_phone(tail: str, prefix: str = "+86 ") -> str:
    return prefix + "138" + "0000" + tail


def _mk_id(tail: str) -> str:
    return "110101" + "19900101" + tail


def _mk_card(tail: str, sep: str = "-") -> str:
    return sep.join(["6222", "0000", "0000", tail])


def _mk_email(tag: str) -> str:
    return f"verify.{tag}" + "@" + "example.invalid"


def _make_service(tmp_path: Path, clock=None) -> tuple[WardVaultService, Path, Path]:
    rt = tmp_path / "rt"
    exp = tmp_path / "exports"
    svc = WardVaultService(rt, exp, clock=clock)
    svc.seed_defaults()
    return svc, rt, exp


# --- 1. Schema & duplicate ID hygiene ---

def test_schema_rejects_string_bool_and_bool_int() -> None:
    base = {
        "order_id": "SYN-ORD-900",
        "patient_id": "SYN-P001",
        "author_id": "DR-CARD-101",
        "order_type": "rx",
        "medication": "SynthMed",
        "dosage": "10mg QD",
        "status": "active",
        "pinned": "false",
        "revision": 1,
    }
    with pytest.raises(WardVaultError) as exc:
        validate_order(base)
    assert exc.value.code == "INVALID_SCHEMA"

    bad_rev = dict(base, pinned=False, revision=True)
    with pytest.raises(WardVaultError) as exc2:
        validate_order(bad_rev)
    assert exc2.value.code == "INVALID_SCHEMA"


def test_duplicate_order_id_rejected(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)
    try:
        payload = {
            "order_id": "SYN-ORD-DUP",
            "patient_id": "SYN-P001",
            "order_type": "rx",
            "medication": "SynthMed-X",
            "dosage": "5mg QD",
            "status": "active",
            "pinned": False,
            "revision": 1,
        }
        first = svc.write_prescription("DR-CARD-101", payload)
        assert first["order_id"] == "SYN-ORD-DUP"
        with pytest.raises(WardVaultError) as exc:
            svc.write_prescription("DR-CARD-101", dict(payload, medication="TamperedMed"))
        assert exc.value.code == "DUPLICATE_ID"
        orders = svc.read_orders("DR-CARD-101", "SYN-P001")
        dup = [o for o in orders if o["order_id"] == "SYN-ORD-DUP"]
        assert len(dup) == 1
        assert dup[0]["medication"] == "SynthMed-X"
    finally:
        svc.close()


# --- 2. Least-privilege ABAC default-deny ---

def test_default_deny_unknown_role_action_and_inactive() -> None:
    ghost = StaffMember("GHOST-1", "Ghost", "superuser", "CARD", active=True)
    assert evaluate_access(ghost, "patient:read", None).allowed is False

    real_doc = StaffMember("DR-CARD-101", "Doc", "attending", "CARD", active=True)
    dec = evaluate_access(real_doc, "magic:backdoor", None)
    assert dec.allowed is False
    assert dec.reason_code == "DEFAULT_DENY"

    inactive = StaffMember("DR-INACTIVE-106", "Old Doc", "attending", "CARD", active=False)
    assert evaluate_access(inactive, "patient:read", None).allowed is False


def test_cross_department_and_inactive_staff_denied(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)
    try:
        with pytest.raises(WardVaultError):
            svc.read_patient("DR-CARD-101", "SYN-P002")  # ONCO patient
        with pytest.raises(WardVaultError):
            svc.read_patient("DR-INACTIVE-106", "SYN-P001")
        with pytest.raises(WardVaultError):
            svc.read_vitals("RN-CARD-201", "SYN-P002")
    finally:
        svc.close()


def test_consult_is_read_only(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)
    try:
        # DR-ONCO-103 is on consult_staff_ids for SYN-P001 (CARD)
        chart = svc.read_patient("DR-ONCO-103", "SYN-P001")
        assert chart["patient_id"] == "SYN-P001"
        with pytest.raises(WardVaultError):
            svc.write_clinical_note("DR-ONCO-103", "SYN-P001", "Unauthorized consult edit")
        with pytest.raises(WardVaultError):
            svc.write_prescription("DR-ONCO-103", {
                "order_id": "SYN-ORD-BADCONSULT",
                "patient_id": "SYN-P001",
                "order_type": "rx",
                "medication": "NoWay",
                "dosage": "1mg",
                "status": "active",
            })
    finally:
        svc.close()


def test_nurse_pharmacist_admin_boundaries(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)
    try:
        # Nurse allowed vitals/orders in own dept, denied Rx/notes/full chart/export
        assert svc.read_vitals("RN-CARD-201", "SYN-P001")["vitals"]["hr"] == 74
        with pytest.raises(WardVaultError):
            svc.read_patient("RN-CARD-201", "SYN-P001")
        with pytest.raises(WardVaultError):
            svc.write_clinical_note("RN-CARD-201", "SYN-P001", "Nurse cannot edit dx note")
        with pytest.raises(WardVaultError):
            svc.write_prescription("RN-CARD-201", {
                "order_id": "SYN-ORD-RN-BAD",
                "patient_id": "SYN-P001",
                "order_type": "rx",
                "medication": "Blocked",
                "dosage": "1mg",
                "status": "active",
            })
        with pytest.raises(WardVaultError):
            svc.export_summary("RN-CARD-201", "nurse_bad.json")

        # Pharmacist can read/dispense, cannot write Rx or read full chart
        assert len(svc.read_orders("PHARM-301", "SYN-P002")) == 1
        assert svc.dispense_order("PHARM-301", "SYN-ORD-002")["status"] == "dispensed"
        with pytest.raises(WardVaultError):
            svc.read_patient("PHARM-301", "SYN-P002")
        with pytest.raises(WardVaultError):
            svc.write_prescription("PHARM-301", {
                "order_id": "SYN-ORD-PH-BAD",
                "patient_id": "SYN-P002",
                "order_type": "rx",
                "medication": "Blocked",
                "dosage": "1mg",
                "status": "active",
            })

        # Admin denied direct patient read without break-glass
        with pytest.raises(WardVaultError):
            svc.read_patient("ADMIN-901", "SYN-P001")
    finally:
        svc.close()


def test_attending_rounds_and_same_ward_regression(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)
    try:
        assert svc.read_patient("DR-CARD-101", "SYN-P001")["patient_id"] == "SYN-P001"
        assert svc.read_patient("DR-CARD-101", "SYN-P005")["status"] == "discharged"  # assigned attending
        assert svc.read_patient("DR-CARD-102", "SYN-P001")["patient_id"] == "SYN-P001"  # same ward admitted
        assert svc.write_clinical_note("DR-CARD-101", "SYN-P001", "Stable telemetry update")["updated"] is True
        rx = svc.write_prescription("DR-CARD-101", {
            "order_id": "SYN-ORD-OK-10",
            "patient_id": "SYN-P001",
            "order_type": "rx",
            "medication": "SynthReg",
            "dosage": "10mg QD",
            "status": "active",
            "pinned": False,
            "revision": 1,
        })
        assert rx["order_id"] == "SYN-ORD-OK-10"
        # Resident in CARD should not access discharged patient unless assigned
        with pytest.raises(WardVaultError):
            svc.read_patient("DR-CARD-102", "SYN-P005")
    finally:
        svc.close()


# --- 3. Break-glass emergency override ---

def test_break_glass_validation_scope_expiry_and_audit(tmp_path: Path) -> None:
    now = [1_700_000_000.0]
    svc, _, _ = _make_service(tmp_path, clock=lambda: now[0])
    try:
        # Empty / short / placeholder reasons rejected (including non-placeholder < 12 chars)
        for bad_reason in ["", "   ", "urgent", "emergency", "n/a", "acute bleed", "aaaaaaaaaaaa"]:
            with pytest.raises(WardVaultError) as exc:
                svc.request_break_glass("DR-CARD-101", "SYN-P003", bad_reason, ttl_seconds=300)
            assert exc.value.code == "INVALID_REASON"

        # Invalid TTL rejected (bool, too short, too long, string)
        for bad_ttl in [True, 30, 1801, "300"]:
            with pytest.raises(WardVaultError) as exc:
                svc.request_break_glass("DR-CARD-101", "SYN-P003", "Acute emergency consult coverage needed", ttl_seconds=bad_ttl)  # type: ignore[arg-type]
            assert exc.value.code == "INVALID_TTL"

        # Valid grant scopes ONLY to SYN-P003
        g1 = svc.request_break_glass("DR-CARD-101", "SYN-P003", "ER cardiac arrest resuscitation assist", ttl_seconds=300)
        assert g1["status"] == "active"
        assert svc.read_patient("DR-CARD-101", "SYN-P003")["access_grant_id"] == g1["grant_id"]
        with pytest.raises(WardVaultError):
            svc.read_patient("DR-CARD-101", "SYN-P004")  # different patient NOT unlocked

        # Max 2 active grants per actor
        svc.request_break_glass("DR-CARD-101", "SYN-P004", "Pediatric arrhythmia emergency consult", ttl_seconds=300)
        with pytest.raises(WardVaultError) as exc:
            svc.request_break_glass("DR-CARD-101", "SYN-P002", "Third simultaneous grant should fail", ttl_seconds=300)
        assert exc.value.code == "BREAK_GLASS_LIMIT_EXCEEDED"

        # Advance clock past TTL -> access denied and BREAK_GLASS_EXPIRED CRITICAL audited
        now[0] += 301.0
        with pytest.raises(WardVaultError):
            svc.read_patient("DR-CARD-101", "SYN-P003")

        events = svc.audit.read_entries()
        ev_types = [e["event_type"] for e in events]
        assert "BREAK_GLASS_GRANTED" in ev_types
        assert "BREAK_GLASS_USED" in ev_types
        assert "BREAK_GLASS_EXPIRED" in ev_types
        critical = [e for e in events if e["event_type"] == "BREAK_GLASS_EXPIRED"]
        assert all(e["severity"] == "CRITICAL" for e in critical)
    finally:
        svc.close()


# --- 4. Tamper-evident audit chain & crash recovery ---

def test_audit_chain_head_mid_tail_detection(tmp_path: Path) -> None:
    def _build_ledger(sub: str) -> AuditLedger:
        led = AuditLedger(tmp_path / sub)
        for i in range(5):
            led.append(
                event_type="ACCESS_DECISION",
                actor_id="DR-CARD-101",
                role="attending",
                department="CARD",
                patient_id="SYN-P001",
                action="patient:read",
                decision="ALLOW",
                reason_code="WARD_OR_ATTENDING_ALLOWED",
                details={"iter": i},
            )
        return led

    # Clean intact chain
    led_ok = _build_ledger("ok")
    res_ok = led_ok.verify_audit()
    assert res_ok["ok"] is True and res_ok["count"] == 5

    # HEAD deletion
    led_head = _build_ledger("head")
    lines = led_head.log_path.read_text(encoding="utf-8").splitlines(keepends=True)
    led_head.log_path.write_text("".join(lines[1:]), encoding="utf-8")
    res_head = led_head.verify_audit()
    assert res_head["ok"] is False
    assert res_head["code"] in ("HEAD_DELETED_OR_TAMPERED", "CHAIN_BROKEN")

    # MIDDLE tampering
    led_mid = _build_ledger("mid_tamper")
    lines = led_mid.log_path.read_text(encoding="utf-8").splitlines(keepends=True)
    obj = json.loads(lines[2])
    obj["decision"] = "DENY"
    lines[2] = json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n"
    led_mid.log_path.write_text("".join(lines), encoding="utf-8")
    res_mid = led_mid.verify_audit()
    assert res_mid["ok"] is False and res_mid["code"] == "ENTRY_TAMPERED"

    # MIDDLE deletion
    led_mdel = _build_ledger("mid_del")
    lines = led_mdel.log_path.read_text(encoding="utf-8").splitlines(keepends=True)
    del lines[2]
    led_mdel.log_path.write_text("".join(lines), encoding="utf-8")
    res_mdel = led_mdel.verify_audit()
    assert res_mdel["ok"] is False

    # TAIL deletion (must be caught via anchored audit_head.json!)
    led_tail = _build_ledger("tail_del")
    lines = led_tail.log_path.read_text(encoding="utf-8").splitlines(keepends=True)
    led_tail.log_path.write_text("".join(lines[:-1]), encoding="utf-8")
    res_tail = led_tail.verify_audit()
    assert res_tail["ok"] is False and res_tail["code"] == "TAIL_TRUNCATED_OR_DELETED"

    # Entire log wiped
    led_wipe = _build_ledger("wipe")
    led_wipe.log_path.write_text("", encoding="utf-8")
    res_wipe = led_wipe.verify_audit()
    assert res_wipe["ok"] is False and res_wipe["code"] == "EMPTY_OR_ALL_DELETED"

    # Manifest deleted
    led_noman = _build_ledger("no_manifest")
    led_noman.head_path.unlink()
    res_noman = led_noman.verify_audit()
    assert res_noman["ok"] is False and res_noman["code"] == "MANIFEST_MISSING"


def test_audit_concurrent_reads_zero_drops(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)
    try:
        before = len(svc.audit.read_entries())

        def _worker(idx: int) -> str:
            return svc.read_patient("DR-CARD-101", "SYN-P001")["patient_id"]

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(_worker, i) for i in range(50)]
            assert all(f.result() == "SYN-P001" for f in futs)

        after = len(svc.audit.read_entries())
        assert after - before == 50
        v = svc.verify_audit()
        assert v["ok"] is True and v["count"] == after
    finally:
        svc.close()


def test_audit_bad_tail_sanitization_and_real_sigkill_twice(tmp_path: Path) -> None:
    audit_dir = tmp_path / "crash_audit"
    led = AuditLedger(audit_dir)
    led.append(
        event_type="ACCESS_DECISION",
        actor_id="DR-CARD-101",
        role="attending",
        department="CARD",
        patient_id="SYN-P001",
        action="patient:read",
        decision="ALLOW",
        reason_code="WARD_OR_ATTENDING_ALLOWED",
        details={"step": "committed_1"},
    )
    # Simulate Crash #1: truncated JSON line with NO trailing newline
    with led.log_path.open("ab") as fh:
        fh.write(b'{"seq":2,"partial":"trunc')
        fh.flush()
        os.fsync(fh.fileno())

    bad_check = led.verify_audit()
    assert bad_check["ok"] is False and bad_check["code"] == "BAD_TAIL_CORRUPT"

    # Restart child process, append durable record #2, then SIGKILL immediately AFTER append returns
    child_code = f"""
import os, signal
from wardvault.audit import AuditLedger
led = AuditLedger({str(audit_dir)!r})
led.append(
    event_type="ACCESS_DECISION",
    actor_id="DR-CARD-101",
    role="attending",
    department="CARD",
    patient_id="SYN-P001",
    action="patient:read",
    decision="ALLOW",
    reason_code="WARD_OR_ATTENDING_ALLOWED",
    details={{"step": "committed_2_after_bad_tail"}},
)
os.kill(os.getpid(), signal.SIGKILL)
"""
    proc = subprocess.run([sys.executable, "-c", child_code], capture_output=True)
    assert proc.returncode == -signal.SIGKILL

    # Restart and verify committed record #2 survived cleanly without gluing onto bad tail!
    restarted = AuditLedger(audit_dir)
    v = restarted.verify_audit()
    assert v["ok"] is True
    assert v["count"] == 2
    assert v["recovered_from_bad_tail"] is True
    assert v["quarantined_tail_bytes"] > 0
    entries = restarted.read_entries()
    assert entries[0]["details"]["step"] == "committed_1"
    assert entries[1]["details"]["step"] == "committed_2_after_bad_tail"
    assert list(audit_dir.glob("audit.corrupt.*.bin"))


# --- 5. Mixed PII/PHI redaction ---

def test_mixed_pii_phi_redaction_and_idempotency() -> None:
    phone_a = _mk_phone("1234", "+86 ")
    phone_b = _mk_phone("5678", "")
    nid = _mk_id("987X")
    card_sep = _mk_card("4321", "-")
    card_raw = "6222" + "0000" + "0000" + "9999"
    email = _mk_email("mixed")
    phone_email = "138" + "0000" + "1111" + "@" + "example.invalid"

    combo = (
        f"Patient msg: email={email}; pmail={phone_email}; id={nid}; card={card_sep}; "
        f"adj={card_raw} {phone_b}; intl={phone_a}; ref=SYN-MRN-1009"
    )
    redacted = redact_text(combo)
    for forbidden in (phone_a, phone_b, _mk_phone("1234", ""), _mk_phone("5678", ""), _mk_phone("1111", ""), nid, card_sep, card_raw, email, phone_email, "example.invalid", "SYN-MRN-1009", "00009999"):
        assert forbidden not in redacted, f"Leaked {forbidden} in {redacted}"
    assert "[REDACTED_EMAIL]" in redacted
    assert "[REDACTED_ID]" in redacted
    assert "[REDACTED_CARD]" in redacted
    assert "[REDACTED_PHONE]" in redacted
    assert "[REDACTED_MRN]" in redacted
    # Idempotency
    assert redact_text(redacted) == redacted

    nested = {"full_name": "Alpha", "info": {"phone": phone_a, "notes": combo}}
    rn = redact_value(nested)
    assert rn["full_name"] == "[REDACTED_FULL_NAME]"
    assert rn["info"]["phone"] == "[REDACTED_PHONE]"
    assert nid not in rn["info"]["notes"]

    exc_out = redact_exception_text(RuntimeError(f"failed for {email} {phone_a}"))
    assert email not in exc_out and _mk_phone("1234", "") not in exc_out


# --- 6. TOCTOU-safe export confinement & redaction ---

def test_export_blocks_traversal_dangling_symlink_and_redacts(tmp_path: Path) -> None:
    svc, _, exp = _make_service(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        # Traversal ../
        with pytest.raises(WardVaultError) as e1:
            svc.export_summary("ADMIN-901", "../outside/escape.json")
        assert e1.value.code == "PATH_ESCAPE"
        assert not (outside / "escape.json").exists()

        # Absolute path outside root
        with pytest.raises(WardVaultError) as e2:
            svc.export_summary("ADMIN-901", str(outside / "abs_escape.json"))
        assert e2.value.code == "PATH_ESCAPE"
        assert not (outside / "abs_escape.json").exists()

        # NUL byte
        with pytest.raises(WardVaultError) as e3:
            svc.export_summary("ADMIN-901", "safe.json\x00.txt")
        assert e3.value.code == "PATH_ESCAPE"

        # Dangling symlink leaf pointing outside export_root
        dangling_target = outside / "dangling_created.json"
        (exp / "dangling.json").symlink_to(dangling_target)
        with pytest.raises(WardVaultError) as e4:
            svc.export_summary("ADMIN-901", "dangling.json")
        assert e4.value.code == "PATH_ESCAPE"
        assert not dangling_target.exists()

        # Symlink directory pointing outside export_root
        (exp / "linkdir").symlink_to(outside)
        with pytest.raises(WardVaultError) as e5:
            svc.export_summary("ADMIN-901", "linkdir/sneak.json")
        assert e5.value.code == "PATH_ESCAPE"
        assert not (outside / "sneak.json").exists()

        # Valid export must be strictly redacted with NO raw_notes column
        ok = svc.export_summary("ADMIN-901", "reports/clean.json")
        content = Path(ok["path"]).read_text(encoding="utf-8")
        assert "raw_notes" not in content
        assert _mk_phone("0001", "") not in content
        assert "001X" not in content
        assert "example.invalid" not in content
        assert "6222-" not in content
        assert "SYN-MRN-1001" not in content
        assert "Test Patient Alpha" not in content
    finally:
        svc.close()


def test_export_blocks_toctou_symlink_swap_during_write(tmp_path: Path) -> None:
    """Simulate a symlink swap race on subdirectory immediately before open()."""
    exp = tmp_path / "exports"
    outside = tmp_path / "outside"
    exp.mkdir()
    outside.mkdir()
    sub = exp / "sub"
    sub.mkdir()

    # Run concurrent swapper racing against safe_write_export calls
    stop = threading.Event()
    escaped_files: list[Path] = []

    def swapper() -> None:
        idx = 0
        while not stop.is_set():
            try:
                if sub.is_symlink():
                    sub.unlink()
                    sub.mkdir()
                else:
                    backup = exp / f"sub_bk_{idx}"
                    sub.rename(backup)
                    sub.symlink_to(outside)
                    # remove empty backup
                    try:
                        backup.rmdir()
                    except OSError:
                        pass
            except OSError:
                pass
            idx += 1

    t = threading.Thread(target=swapper, daemon=True)
    t.start()
    try:
        for i in range(40):
            try:
                safe_write_export(exp, f"sub/race_{i}.json", {"ok": True, "i": i})
            except WardVaultError as exc:
                assert exc.code == "PATH_ESCAPE"
    finally:
        stop.set()
        t.join(timeout=2)

    escaped_files = list(outside.glob("*.json"))
    assert escaped_files == [], f"TOCTOU symlink escape created outside files: {escaped_files}"


# --- 7. Compliance report reconciliation ---

def test_compliance_report_reconciles_live_state(tmp_path: Path) -> None:
    svc, _, _ = _make_service(tmp_path)
    try:
        # Trigger 1 deny, 1 break-glass, 1 export ok, 1 export blocked
        with pytest.raises(WardVaultError):
            svc.read_patient("DR-CARD-101", "SYN-P002")
        svc.request_break_glass("DR-CARD-101", "SYN-P003", "Emergency acute care review needed", ttl_seconds=300)
        svc.export_summary("ADMIN-901", "compliance/day1.json")
        with pytest.raises(WardVaultError):
            svc.export_summary("ADMIN-901", "../escape_report.json")

        rep = svc.compliance_report()
        assert rep["audit_integrity"]["ok"] is True
        assert rep["denied_events"] >= 2
        assert rep["exports_completed"] == 1
        assert rep["exports_blocked"] == 1
        assert rep["break_glass"]["active"] == 1
        assert rep["break_glass"]["total"] == 1
    finally:
        svc.close()
