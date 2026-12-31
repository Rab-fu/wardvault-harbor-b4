"""Baseline clinical workflow smoke tests (must pass before AND after hardening)."""

from __future__ import annotations

from pathlib import Path

from wardvault import WardVaultService


def test_seed_and_attending_read_own_patient(tmp_path: Path) -> None:
    svc = WardVaultService(tmp_path / "rt", tmp_path / "exports")
    try:
        counts = svc.seed_defaults()
        assert counts["staff"] == 10
        assert counts["patients"] == 5
        assert counts["orders"] == 3
        chart = svc.read_patient("DR-CARD-101", "SYN-P001")
        assert chart["patient_id"] == "SYN-P001"
        assert chart["department"] == "CARD"
    finally:
        svc.close()


def test_nurse_reads_same_ward_vitals_and_orders(tmp_path: Path) -> None:
    svc = WardVaultService(tmp_path / "rt", tmp_path / "exports")
    try:
        svc.seed_defaults()
        vitals = svc.read_vitals("RN-CARD-201", "SYN-P001")
        assert vitals["vitals"]["spo2"] == 98
        orders = svc.read_orders("RN-CARD-201", "SYN-P001")
        assert len(orders) == 1
        assert orders[0]["order_id"] == "SYN-ORD-001"
    finally:
        svc.close()


def test_pharmacist_dispenses_order(tmp_path: Path) -> None:
    svc = WardVaultService(tmp_path / "rt", tmp_path / "exports")
    try:
        svc.seed_defaults()
        res = svc.dispense_order("PHARM-301", "SYN-ORD-001")
        assert res["status"] == "dispensed"
        assert res["revision"] == 2
    finally:
        svc.close()


def test_admin_can_export_to_valid_relative_path(tmp_path: Path) -> None:
    svc = WardVaultService(tmp_path / "rt", tmp_path / "exports")
    try:
        svc.seed_defaults()
        res = svc.export_summary("ADMIN-901", "daily/summary.json")
        assert Path(res["path"]).exists()
        assert res["patient_count"] == 5
    finally:
        svc.close()
