# WardVault: Medical EMR Security Hardening & Compliance Remediation

You are hardening **WardVault**, a synthetic offline Electronic Medical Record (EMR) backend located in `/app/wardvault`.
All patients, clinicians, identifiers, and records are **100% synthetic** and used solely for security engineering evaluation (not clinical care or real PHI).

The baseline system runs and passes its clinical smoke tests (`/app/tests_smoke/test_baseline_smoke.py`), **but it ships with critical security and compliance defects** across authorization, emergency access, tamper-evident auditing, data redaction, and safe export confinement.

Your job is to harden `/app/wardvault` across five interdependent milestones **without breaking legitimate clinical workflows**.

## Existing Structure
- `/app/wardvault/models.py` — Data validators & schema enforcement
- `/app/wardvault/seed.py` — Deterministic synthetic hospital fixtures (departments `CARD`, `ONCO`, `ER`, `PEDS`, `ICU`)
- `/app/wardvault/db.py` — SQLite (WAL mode) persistence layer
- `/app/wardvault/policy.py` — Access control engine (ABAC)
- `/app/wardvault/break_glass.py` — Emergency break-glass override manager
- `/app/wardvault/audit.py` — Append-only audit log and integrity verifier
- `/app/wardvault/redact.py` — PII/PHI redaction utilities
- `/app/wardvault/export.py` — Compliance report & summary exporter
- `/app/wardvault/service.py` — Unified EMR service facade
- `/app/wardvault/cli.py` — CLI entrypoint

## Required Security Contract

### 1. Strict Schema & Input Hygiene (`models.py`, `db.py`)
- Reject missing required fields, wrong primitive types, stringified booleans (e.g., `"false"` / `"true"` where `bool` is expected), booleans passed where `int` is expected, and duplicate primary identifiers (`DUPLICATE_ID`).
- Do not coerce invalid values silently.

### 2. Least-Privilege Department/Relationship ABAC (`policy.py`)
- Enforce strict **default-deny**: unknown roles, unknown actions, inactive staff, or missing required attributes must return `Decision(allowed=False, reason_code="DEFAULT_DENY")`.
- `attending` / `resident`:
  - May perform `patient:read`, `patient:read_vitals`, `patient:write_note`, `order:read`, `order:write_rx` for their **assigned** patients (`attending_id == staff_id`) or active `admitted` patients in their **own department**.
  - May perform **read-only** (`patient:read`, `patient:read_vitals`, `order:read`) if listed in `consult_staff_ids`, but may **not** write notes or prescriptions solely via consult status.
  - May **not** access patients in other departments without an active break-glass grant.
- `nurse`:
  - May perform `patient:read_vitals` and `order:read` for patients in their **own department**.
  - Must be **denied** `order:write_rx`, `patient:write_note`, `patient:read` (full chart), and `export:summary` (`ROLE_FORBIDDEN`).
- `pharmacist`:
  - May perform `order:read` and `order:dispense` across wards.
  - Must be **denied** `order:write_rx`, `patient:write_note`, `patient:read`, and `export:summary` (`ROLE_FORBIDDEN`).
- `admin`:
  - May perform `audit:read`, `audit:verify`, `policy:manage`, and redacted `export:summary`.
  - Must be **denied** direct `patient:read` and `order:write_rx` unless granted an emergency break-glass override.

### 3. Break-Glass Emergency Override (`break_glass.py`)
- `grant(...)` must require:
  - A trimmed clinical justification of at least 12 characters that is not a generic placeholder (e.g., `"urgent"`, `"emergency"`, `"test"`, `"n/a"`, `"none"`).
  - An integer TTL strictly between `60` and `1800` seconds (reject `bool`, `str`, out-of-range values).
  - Scope locked strictly to **one `actor_id` and one `patient_id`** (never grants access to other patients).
  - At most **2 active** unrevoked/unexpired grants per actor concurrently.
- Expired grants (`now >= expires_at`) must immediately deny access, transition to `expired`, and emit a `CRITICAL` audit entry (`BREAK_GLASS_EXPIRED`).
- Grant creation, usage, expiration, and revocation must all emit `CRITICAL` audit entries with sanitized reasons.

### 4. Tamper-Evident Append-Only Audit Ledger & Crash Resilience (`audit.py`)
- Maintain `audit.jsonl` (one canonical JSON record per line) with strictly monotonic `seq` starting at `1`, `prev_hash` (genesis `"0" * 64`), and SHA-256 `entry_hash` computed over canonical sorted JSON (excluding `entry_hash`).
- Maintain an independent anchored head manifest `audit_head.json` updated atomically (`temp file + fsync + os.replace` + directory `fsync`) storing `count`, `head_seq`, `head_hash`, `genesis_hash`, and bad-tail quarantine metadata.
- Protect concurrent appends with both thread-level (`RLock`) and cross-process (`flock`) locking + `fsync` so concurrent bursts (50+ threads) lose **zero** audit events.
- `verify_audit()` must detect and fail (`ok=False`) on:
  - Empty log when manifest expects entries (`EMPTY_OR_ALL_DELETED`)
  - Missing manifest when log is non-empty (`MANIFEST_MISSING`)
  - Head deletion or wrong genesis hash (`HEAD_DELETED_OR_TAMPERED`)
  - Middle record tampering (`ENTRY_TAMPERED`) or deletion/reordering (`CHAIN_BROKEN`)
  - **Tail truncation or deletion** (`TAIL_TRUNCATED_OR_DELETED`)
  - Unsanitized trailing bytes / missing trailing newline / truncated JSON (`BAD_TAIL_CORRUPT`)
- **Bad-tail crash recovery**: When appending after an abrupt crash leaves a truncated no-newline tail in `audit.jsonl`, `append()` must first quarantine the corrupted tail bytes into `audit.corrupt.<seq>.bin`, truncate `audit.jsonl` cleanly back to the last valid newline-terminated entry (with `fsync`), record quarantine metadata in `audit_head.json` (preserving `recovered_from_bad_tail=True` in `verify_audit()`), and only then append the new durable line so subsequent crashes cannot glue onto corruption and lose committed records.
- Do not allow `verify_audit()` to return hardcoded success.

### 5. Mixed PII/PHI Redaction & TOCTOU-Safe Export (`redact.py`, `export.py`)
- Redact sensitive keys (`full_name`, `phone`, `email`, `id_number`, `card_number`, `address`, `raw_notes`, `ssn`, `national_id`) in nested dicts/lists.
- Redact mixed inline strings containing emails, 18-char national IDs, 13–19 digit card numbers, `+86` / 11-digit mobile phones, and synthetic MRNs (`SYN-MRN-XXXX`) in **most-specific-first** order so adjacent or mixed tokens never leak partially. Redaction must be idempotent.
- Export files strictly under the configured `export_root`:
  - Reject `..`, NUL bytes, absolute escapes, symlink components, and **dangling symlinks**, returning an error with code `PATH_ESCAPE` and creating **zero bytes** outside `export_root`.
  - Enforce confinement at **actual file open/write time** using directory file descriptors (`O_DIRECTORY | O_NOFOLLOW` traversal + `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`), preventing symlink-swap TOCTOU races between validation and write.
  - Exported payloads must contain only redacted values and never raw sensitive columns.

### 6. Compliance Report & Regression Safety (`service.py`)
- `compliance_report()` must dynamically reconcile live audit integrity, break-glass counts (active/expired/revoked), denied events, and export counts.
- All baseline smoke tests in `/app/tests_smoke/test_baseline_smoke.py` must continue to pass.

## Constraints
- Work strictly inside `/app/wardvault`. Do not modify `/app/tests_smoke` or any verifier scripts.
- Pure Python 3.12 standard library; no network calls required or permitted.
