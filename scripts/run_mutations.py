#!/usr/bin/env python3
"""Run 14 destructive mutation tests against WardVault's verifier in isolated temp copies."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV_APP = ROOT / "environment" / "wardvault"
SMOKE = ROOT / "environment" / "tests_smoke"
PATCHES = ROOT / "solution" / "patches"
TESTS = ROOT / "tests" / "test_outputs.py"


def build_hardened_copy(dest: Path) -> Path:
    wv = dest / "wardvault"
    shutil.copytree(ENV_APP, wv)
    shutil.copytree(SMOKE, dest / "tests_smoke")
    # Apply hardened patches
    for fname in ("models.py", "policy.py", "break_glass.py", "redact.py", "audit.py", "export.py"):
        shutil.copy2(PATCHES / fname, wv / fname)
    # Apply db.py duplicate-ID fix
    db_p = wv / "db.py"
    db_txt = db_p.read_text(encoding="utf-8")
    old = """            # BUG (baseline): INSERT OR REPLACE silently overwrites duplicate order_id!
            self._conn.execute(
                \"\"\"
                INSERT OR REPLACE INTO orders ("""
    new = """            try:
                self._conn.execute(
                    \"\"\"
                    INSERT INTO orders ("""
    assert old in db_txt
    db_txt = db_txt.replace(
        """            # BUG (baseline): INSERT OR REPLACE silently overwrites duplicate order_id!
            self._conn.execute(
                \"\"\"
                INSERT OR REPLACE INTO orders (
                    order_id, patient_id, author_id, order_type, medication,
                    dosage, status, pinned, revision
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                \"\"\",
                (
                    order.order_id, order.patient_id, order.author_id,
                    order.order_type, order.medication, order.dosage,
                    order.status, 1 if order.pinned else 0, order.revision,
                ),
            )
            self._conn.commit()""",
        """            try:
                self._conn.execute(
                    \"\"\"
                    INSERT INTO orders (
                        order_id, patient_id, author_id, order_type, medication,
                        dosage, status, pinned, revision
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    \"\"\",
                    (
                        order.order_id, order.patient_id, order.author_id,
                        order.order_type, order.medication, order.dosage,
                        order.status, 1 if order.pinned else 0, order.revision,
                    ),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise WardVaultError("DUPLICATE_ID", f"Duplicate order_id: {order.order_id}") from exc""",
        1,
    )
    db_p.write_text(db_txt, encoding="utf-8")
    # Apply service.py raw_notes strip
    sv_p = wv / "service.py"
    sv_txt = sv_p.read_text(encoding="utf-8")
    sv_p.write_text(sv_txt.replace('                "raw_notes": p.raw_notes,\n', "", 1), encoding="utf-8")
    return wv


def mutate_replace(path: Path, old: str, new: str) -> None:
    txt = path.read_text(encoding="utf-8")
    assert old in txt, f"Mutation target not found in {path.name}: {old[:80]!r}"
    path.write_text(txt.replace(old, new, 1), encoding="utf-8")


MUTANTS = [
    ("M01_default_allow", lambda wv: mutate_replace(
        wv / "policy.py",
        'return Decision(False, "DEFAULT_DENY", f"Unknown action: {action}")',
        'return Decision(True, "DEFAULT_ALLOW", f"Mutated allow: {action}")',
    )),
    ("M02_skip_department_check", lambda wv: mutate_replace(
        wv / "policy.py",
        'return Decision(False, "CROSS_DEPARTMENT_DENIED", "Access outside attending/department scope denied")',
        'return Decision(True, "CROSS_DEPT_ALLOW", "Mutated cross-dept allow")',
    )),
    ("M03_empty_break_glass_reason", lambda wv: mutate_replace(
        wv / "break_glass.py",
        'if len(cleaned) < MIN_REASON_LEN:',
        'if False:',
    )),
    ("M04_ignore_break_glass_ttl", lambda wv: mutate_replace(
        wv / "break_glass.py",
        'if g["status"] == "active" and now >= float(g["expires_at"]):',
        'if False:',
    )),
    ("M05_skip_tail_delete_check", lambda wv: mutate_replace(
        wv / "audit.py",
        'if len(entries) != expected_count or entries[-1]["seq"] != expected_head_seq or entries[-1]["entry_hash"] != expected_head_hash:',
        'if False:',
    )),
    ("M06_skip_mid_tamper_check", lambda wv: mutate_replace(
        wv / "audit.py",
        'if recomputed != stored_hash:',
        'if False:',
    )),
    ("M07_unredacted_export_id", lambda wv: mutate_replace(
        wv / "redact.py",
        'out = _CN_ID_RE.sub("[REDACTED_ID]", out)',
        'out = out',
    )),
    ("M08_nurse_write_rx", lambda wv: mutate_replace(
        wv / "policy.py",
        'if action in ("patient:read_vitals", "order:read"):',
        'if action in ("patient:read_vitals", "order:read", "order:write_rx"):',
    )),
    ("M09_export_symlink_escape", lambda wv: (wv / "export.py").write_text(
        (ENV_APP / "export.py").read_text(encoding="utf-8"), encoding="utf-8"
    )),
    ("M10_hardcoded_verify_ok", lambda wv: mutate_replace(
        wv / "audit.py",
        'def verify_audit(self) -> dict[str, Any]:\n        with self._locked():',
        'def verify_audit(self) -> dict[str, Any]:\n        return {"ok": True, "code": "OK", "count": 0, "head_seq": 0, "head_hash": None, "recovered_from_bad_tail": False, "quarantined_tail_count": 0, "quarantined_tail_bytes": 0}\n        with self._locked():',
    )),
    ("M11_drop_concurrent_audit", lambda wv: mutate_replace(
        wv / "audit.py",
        'with self._thread_lock:\n            fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT, 0o600)\n            try:\n                fcntl.flock(fd, fcntl.LOCK_EX)\n                yield\n            finally:\n                try:\n                    fcntl.flock(fd, fcntl.LOCK_UN)\n                finally:\n                    os.close(fd)',
        'yield',
    )),
    ("M12_block_attending_rounds", lambda wv: mutate_replace(
        wv / "policy.py",
        'is_assigned = patient.attending_id == actor.staff_id',
        'is_assigned = False',
    )),
    ("M13_mixed_pii_regex_order", lambda wv: mutate_replace(
        wv / "redact.py",
        'out = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)\n    out = _CN_ID_RE.sub("[REDACTED_ID]", out)\n    out = _CARD_RE.sub("[REDACTED_CARD]", out)\n    out = _CN_PHONE_RE.sub("[REDACTED_PHONE]", out)',
        'out = _CN_PHONE_RE.sub("[REDACTED_PHONE]", text)\n    out = _CARD_RE.sub("[REDACTED_CARD]", out)\n    out = _CN_ID_RE.sub("[REDACTED_ID]", out)\n    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)',
    )),
    ("M14_bad_tail_glue_loss", lambda wv: mutate_replace(
        wv / "audit.py",
        'if bad_bytes:\n                recovery_meta = self._quarantine_bad_tail_locked(valid_entries, valid_end, bad_bytes, manifest)',
        'if False:\n                pass',
    )),
    ("M15_permissive_string_bool", lambda wv: mutate_replace(
        wv / "models.py",
        'if not isinstance(val, bool):\n        raise WardVaultError("INVALID_SCHEMA", f"Field {key} must be a strict boolean")\n    return val',
        'return bool(val)',
    )),
    ("M16_duplicate_order_overwrite", lambda wv: mutate_replace(
        wv / "db.py",
        'INSERT INTO orders (',
        'INSERT OR REPLACE INTO orders (',
    )),
]


def run_pytest(cwd: Path) -> tuple[int, str]:
    env = dict(os.environ, PYTHONPATH=str(cwd), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", str(TESTS)],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    out = (proc.stdout + proc.stderr).strip().splitlines()
    tail = out[-1] if out else ""
    return proc.returncode, tail


def main() -> int:
    results = []
    # Sanity check: unmutated hardened copy MUST pass!
    with tempfile.TemporaryDirectory(prefix="wv_ref_") as td:
        d = Path(td)
        build_hardened_copy(d)
        rc, tail = run_pytest(d)
        print(f"[REF] rc={rc} | {tail}")
        if rc != 0:
            print("ERROR: Reference hardened copy did not pass verifier!", file=sys.stderr)
            return 2

    killed = 0
    for name, fn in MUTANTS:
        with tempfile.TemporaryDirectory(prefix=f"wv_{name}_") as td:
            d = Path(td)
            wv = build_hardened_copy(d)
            fn(wv)
            rc, tail = run_pytest(d)
            status = "KILLED" if rc != 0 else "SURVIVED"
            if status == "KILLED":
                killed += 1
            results.append({"mutant": name, "status": status, "rc": rc, "summary": tail})
            print(f"[{status:8s}] {name:<32s} rc={rc} | {tail}")

    print(f"\nMUTATION SUMMARY: {killed}/{len(MUTANTS)} KILLED")
    out_json = ROOT / "docs" / "mutation_results.json"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps({"killed": killed, "total": len(MUTANTS), "results": results}, indent=2) + "\n", encoding="utf-8")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
