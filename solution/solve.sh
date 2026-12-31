#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCH_DIR="${SCRIPT_DIR}/patches"
TARGET_DIR="/app/wardvault"

cp "${PATCH_DIR}/models.py" "${TARGET_DIR}/models.py"
cp "${PATCH_DIR}/policy.py" "${TARGET_DIR}/policy.py"
cp "${PATCH_DIR}/break_glass.py" "${TARGET_DIR}/break_glass.py"
cp "${PATCH_DIR}/redact.py" "${TARGET_DIR}/redact.py"
cp "${PATCH_DIR}/audit.py" "${TARGET_DIR}/audit.py"
cp "${PATCH_DIR}/export.py" "${TARGET_DIR}/export.py"

# Patch db.py: replace INSERT OR REPLACE with strict INSERT rejecting duplicate order_id
python3 - <<'PY'
from pathlib import Path
db_path = Path("/app/wardvault/db.py")
text = db_path.read_text(encoding="utf-8")
old_block = '''            # BUG (baseline): INSERT OR REPLACE silently overwrites duplicate order_id!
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
            self._conn.commit()'''
new_block = '''            try:
                self._conn.execute(
                    """
                    INSERT INTO orders (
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
            except sqlite3.IntegrityError as exc:
                raise WardVaultError("DUPLICATE_ID", f"Duplicate order_id or invalid patient_id: {order.order_id}") from exc'''
assert old_block in text, "Expected db.py baseline block not found"
db_path.write_text(text.replace(old_block, new_block, 1), encoding="utf-8")

# Patch service.py: strip raw_notes from exported rows explicitly (defense-in-depth)
svc_path = Path("/app/wardvault/service.py")
svc_text = svc_path.read_text(encoding="utf-8")
old_export = '''                "diagnosis": p.diagnosis,
                "raw_notes": p.raw_notes,
            }'''
new_export = '''                "diagnosis": p.diagnosis,
            }'''
assert old_export in svc_text, "Expected service.py export block not found"
svc_path.write_text(svc_text.replace(old_export, new_export, 1), encoding="utf-8")
print("WardVault hardened reference patches applied successfully.")
PY
