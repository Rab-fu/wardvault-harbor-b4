#!/usr/bin/env python3
"""Executable M1-M5 milestone checkpoint verifier for WardVault (#17200)."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "environment"))


def run_checkpoints() -> dict[str, dict]:
    results = {}
    # M1: Baseline vulnerable reproduction works & smoke passes
    from wardvault import WardVaultService, WardVaultError
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        svc = WardVaultService(t / "rt", t / "exp")
        counts = svc.seed_defaults()
        svc.read_patient("DR-CARD-101", "SYN-P001")
        cross_allowed = svc.check_access("DR-CARD-101", "patient:read", "SYN-P002").allowed
        audit_ok = svc.verify_audit()["ok"]
        svc.close()
        results["M1_baseline_vuln_repro"] = {
            "passed": counts["patients"] == 5 and cross_allowed is True and audit_ok is True,
            "detail": f"seeded={counts}, baseline_cross_dept_allowed={cross_allowed}, baseline_blind_audit_ok={audit_ok}",
        }

    # M2-M5 on isolated hardened copy via fresh subprocesses
    import subprocess
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        wv = d / "wardvault"
        shutil.copytree(ROOT / "environment" / "wardvault", wv)
        for fn in ("models.py", "policy.py", "break_glass.py", "redact.py", "audit.py", "export.py"):
            shutil.copy2(ROOT / "solution" / "patches" / fn, wv / fn)
        db_p = wv / "db.py"
        db_txt = db_p.read_text(encoding="utf-8")
        db_p.write_text(db_txt.replace("INSERT OR REPLACE INTO orders (", "INSERT INTO orders ("), encoding="utf-8")
        sv_p = wv / "service.py"
        sv_p.write_text(sv_p.read_text(encoding="utf-8").replace('                "raw_notes": p.raw_notes,\n', "", 1), encoding="utf-8")

        checks = {
            "M2_abac_default_deny": """
from wardvault import WardVaultService, WardVaultError
import tempfile, pathlib
with tempfile.TemporaryDirectory() as t:
    s = WardVaultService(pathlib.Path(t)/'r', pathlib.Path(t)/'e'); s.seed_defaults()
    assert not s.check_access('DR-CARD-101', 'patient:read', 'SYN-P002').allowed
    assert not s.check_access('RN-CARD-201', 'order:write_rx', 'SYN-P001').allowed
    assert not s.check_access('ADMIN-901', 'patient:read', 'SYN-P001').allowed
    print('OK')
""",
            "M3_break_glass_ttl_audit": """
from wardvault import WardVaultService, WardVaultError
import tempfile, pathlib
now = [1700000000.0]
with tempfile.TemporaryDirectory() as t:
    s = WardVaultService(pathlib.Path(t)/'r', pathlib.Path(t)/'e', clock=lambda: now[0]); s.seed_defaults()
    try:
        s.request_break_glass('DR-CARD-101', 'SYN-P003', 'urgent', 300); raise AssertionError
    except WardVaultError as e:
        assert e.code == 'INVALID_REASON'
    g = s.request_break_glass('DR-CARD-101', 'SYN-P003', 'Acute emergency consult coverage needed', 120)
    assert s.read_patient('DR-CARD-101', 'SYN-P003')['access_grant_id'] == g['grant_id']
    now[0] += 121.0
    assert not s.check_access('DR-CARD-101', 'patient:read', 'SYN-P003').allowed
    print('OK')
""",
            "M4_audit_chain_redact_export": """
from wardvault import WardVaultService, WardVaultError
from wardvault.redact import redact_text
import tempfile, pathlib
with tempfile.TemporaryDirectory() as t:
    p = pathlib.Path(t)
    s = WardVaultService(p/'r', p/'e'); s.seed_defaults()
    s.read_patient('DR-CARD-101', 'SYN-P001')
    s.read_patient('DR-CARD-101', 'SYN-P005')
    lines = s.audit.log_path.read_text().splitlines(keepends=True)
    s.audit.log_path.write_text(''.join(lines[:-1]))
    assert s.verify_audit()['code'] == 'TAIL_TRUNCATED_OR_DELETED'
    (p/'e'/'dang.json').symlink_to(p/'outside.json')
    try:
        s.export_summary('ADMIN-901', 'dang.json'); raise AssertionError
    except WardVaultError as e:
        assert e.code == 'PATH_ESCAPE'
    assert not (p/'outside.json').exists()
    sample = 'verify.a' + '@' + 'example.invalid ' + '110101' + '19900101' + '001X ' + '138' + '0000' + '0001'
    r = redact_text(sample)
    assert ('138' + '0000' + '0001') not in r and '001X' not in r and 'example.invalid' not in r
    print('OK')
""",
            "M5_rounds_and_compliance": """
from wardvault import WardVaultService
import tempfile, pathlib
with tempfile.TemporaryDirectory() as t:
    s = WardVaultService(pathlib.Path(t)/'r', pathlib.Path(t)/'e'); s.seed_defaults()
    assert s.read_patient('DR-CARD-101', 'SYN-P001')['patient_id'] == 'SYN-P001'
    s.export_summary('ADMIN-901', 'ok/rep.json')
    rep = s.compliance_report()
    assert rep['audit_integrity']['ok'] is True and rep['exports_completed'] == 1
    print('OK')
""",
        }
        import os
        env = dict(os.environ, PYTHONPATH=str(d), PYTHONDONTWRITEBYTECODE="1")
        for key, code in checks.items():
            proc = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=30)
            results[key] = {"passed": proc.returncode == 0, "detail": (proc.stdout + proc.stderr).strip()}
    return results


if __name__ == "__main__":
    res = run_checkpoints()
    all_ok = all(v["passed"] for v in res.values())
    print(json.dumps(res, indent=2, ensure_ascii=False))
    raise SystemExit(0 if all_ok else 1)
