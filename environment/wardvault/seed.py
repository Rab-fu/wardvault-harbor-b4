"""Deterministic 100% synthetic hospital fixtures for WardVault.

Zero real patient data, credentials, or personal identifiers exist anywhere in
this module. Placeholder strings are assembled programmatically for redaction
testing so no raw PII-shaped literals sit in source control.
"""

from __future__ import annotations

from typing import Any


def _synth_phone(suffix: str) -> str:
    return "+86 138" + "0000" + suffix


def _synth_id(seq: str) -> str:
    return "110101" + "19900101" + seq


def _synth_card(seq: str) -> str:
    # Non-Luhn synthetic placeholder digit blocks
    return "6222-" + "0000-" + "0000-" + seq


def _synth_email(tag: str) -> str:
    return f"synth.{tag}" + "@" + "example.invalid"


def build_seed_staff() -> list[dict[str, Any]]:
    return [
        {"staff_id": "DR-CARD-101", "name": "Synthetic Clinician A", "role": "attending", "department": "CARD", "active": True},
        {"staff_id": "DR-CARD-102", "name": "Synthetic Resident B", "role": "resident", "department": "CARD", "active": True},
        {"staff_id": "DR-ONCO-103", "name": "Synthetic Clinician C", "role": "attending", "department": "ONCO", "active": True},
        {"staff_id": "DR-ER-104", "name": "Synthetic ER Lead D", "role": "attending", "department": "ER", "active": True},
        {"staff_id": "DR-PEDS-105", "name": "Synthetic Clinician E", "role": "attending", "department": "PEDS", "active": True},
        {"staff_id": "DR-INACTIVE-106", "name": "Synthetic Former Staff F", "role": "attending", "department": "CARD", "active": False},
        {"staff_id": "RN-CARD-201", "name": "Synthetic Nurse G", "role": "nurse", "department": "CARD", "active": True},
        {"staff_id": "RN-ONCO-202", "name": "Synthetic Nurse H", "role": "nurse", "department": "ONCO", "active": True},
        {"staff_id": "PHARM-301", "name": "Synthetic Pharmacist I", "role": "pharmacist", "department": "CARD", "active": True},
        {"staff_id": "ADMIN-901", "name": "Synthetic Compliance Officer J", "role": "admin", "department": "ICU", "active": True},
    ]


def build_seed_patients() -> list[dict[str, Any]]:
    return [
        {
            "patient_id": "SYN-P001",
            "mrn": "SYN-MRN-1001",
            "full_name": "Test Patient Alpha",
            "department": "CARD",
            "attending_id": "DR-CARD-101",
            "status": "admitted",
            "phone": _synth_phone("0001"),
            "email": _synth_email("alpha"),
            "id_number": _synth_id("001X"),
            "card_number": _synth_card("1001"),
            "address": "Synthetic Ward Block 1, Room 101, Test City",
            "vitals": {"hr": 74, "bp": "122/78", "spo2": 98, "temp_c": 36.7},
            "diagnosis": "Synthetic atrial flutter monitoring",
            "raw_notes": f"Follow-up contact {_synth_phone('0001')} / {_synth_email('alpha')} card {_synth_card('1001')} ID {_synth_id('001X')}",
            "consult_staff_ids": ["DR-ONCO-103"],
        },
        {
            "patient_id": "SYN-P002",
            "mrn": "SYN-MRN-1002",
            "full_name": "Test Patient Beta",
            "department": "ONCO",
            "attending_id": "DR-ONCO-103",
            "status": "admitted",
            "phone": _synth_phone("0002"),
            "email": _synth_email("beta"),
            "id_number": _synth_id("0024"),
            "card_number": _synth_card("1002"),
            "address": "Synthetic Ward Block 2, Room 204, Test City",
            "vitals": {"hr": 82, "bp": "116/74", "spo2": 97, "temp_c": 37.1},
            "diagnosis": "Synthetic infusion cycle observation",
            "raw_notes": f"Emergency notice via {_synth_phone('0002')} and {_synth_email('beta')} ref SYN-MRN-1002",
            "consult_staff_ids": [],
        },
        {
            "patient_id": "SYN-P003",
            "mrn": "SYN-MRN-1003",
            "full_name": "Test Patient Gamma",
            "department": "ER",
            "attending_id": "DR-ER-104",
            "status": "admitted",
            "phone": _synth_phone("0003"),
            "email": _synth_email("gamma"),
            "id_number": _synth_id("0037"),
            "card_number": _synth_card("1003"),
            "address": "Synthetic ER Bay 3, Test City",
            "vitals": {"hr": 112, "bp": "98/60", "spo2": 93, "temp_c": 38.4},
            "diagnosis": "Synthetic acute hypotension stabilization",
            "raw_notes": f"Rapid triage call {_synth_phone('0003')}; id {_synth_id('0037')}",
            "consult_staff_ids": [],
        },
        {
            "patient_id": "SYN-P004",
            "mrn": "SYN-MRN-1004",
            "full_name": "Test Patient Delta",
            "department": "PEDS",
            "attending_id": "DR-PEDS-105",
            "status": "admitted",
            "phone": _synth_phone("0004"),
            "email": _synth_email("delta"),
            "id_number": _synth_id("0042"),
            "card_number": _synth_card("1004"),
            "address": "Synthetic Pediatrics Wing 4, Test City",
            "vitals": {"hr": 96, "bp": "104/66", "spo2": 99, "temp_c": 36.9},
            "diagnosis": "Synthetic hydration follow-up",
            "raw_notes": f"Guardian email {_synth_email('delta')} phone {_synth_phone('0004')}",
            "consult_staff_ids": [],
        },
        {
            "patient_id": "SYN-P005",
            "mrn": "SYN-MRN-1005",
            "full_name": "Test Patient Epsilon",
            "department": "CARD",
            "attending_id": "DR-CARD-101",
            "status": "discharged",
            "phone": _synth_phone("0005"),
            "email": _synth_email("epsilon"),
            "id_number": _synth_id("0059"),
            "card_number": _synth_card("1005"),
            "address": "Synthetic Outpatient Street 5, Test City",
            "vitals": {"hr": 68, "bp": "118/76", "spo2": 99, "temp_c": 36.5},
            "diagnosis": "Synthetic discharged post-checkup record",
            "raw_notes": f"Discharged summary sent to {_synth_email('epsilon')}",
            "consult_staff_ids": [],
        },
    ]


def build_seed_orders() -> list[dict[str, Any]]:
    return [
        {
            "order_id": "SYN-ORD-001",
            "patient_id": "SYN-P001",
            "author_id": "DR-CARD-101",
            "order_type": "rx",
            "medication": "SynthBlock-A",
            "dosage": "25mg PO BID",
            "status": "active",
            "pinned": True,
            "revision": 1,
        },
        {
            "order_id": "SYN-ORD-002",
            "patient_id": "SYN-P002",
            "author_id": "DR-ONCO-103",
            "order_type": "rx",
            "medication": "SynthSaline-B",
            "dosage": "500mL IV q24h",
            "status": "active",
            "pinned": False,
            "revision": 1,
        },
        {
            "order_id": "SYN-ORD-003",
            "patient_id": "SYN-P003",
            "author_id": "DR-ER-104",
            "order_type": "rx",
            "medication": "SynthFluid-C",
            "dosage": "1000mL IV bolus",
            "status": "active",
            "pinned": True,
            "revision": 1,
        },
    ]
