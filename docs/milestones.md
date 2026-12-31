# WardVault Milestone Breakdown (M1–M5)

| Milestone | Scope | Key Modules | Dependency | Executable Checkpoint |
|---|---|---|---|---|
| **M1** | Baseline & vulnerability reproduction (clinical smoke passes while cross-ward read, nurse Rx write, permissive coercion, blind audit, and symlink export escape reproduce cleanly) | `seed.py`, `tests_smoke/test_baseline_smoke.py` | None | `verify_checkpoints.py` → `M1_baseline_vuln_repro` |
| **M2** | Strict schema validation (`"false"` rejected, `bool`-as-`int` rejected, enums enforced), duplicate `order_id` rejection (`DUPLICATE_ID`), and least-privilege default-deny ABAC matrix | `models.py`, `db.py`, `policy.py` | M1 | `verify_checkpoints.py` → `M2_abac_default_deny` |
| **M3** | Break-glass emergency override: non-placeholder clinical justification `>= 12` chars, strict integer TTL `60–1800s`, single-patient scope, max `2` active grants/actor, automatic expiry + `CRITICAL` audit emission | `break_glass.py`, `service.py` | M2 | `verify_checkpoints.py` → `M3_break_glass_ttl_audit` |
| **M4** | Tamper-evident append-only audit ledger (`RLock` + `flock` + SHA-256 chain + atomic `audit_head.json` detecting head/mid/tail deletion + no-newline bad-tail quarantine surviving two consecutive `SIGKILL` crashes), most-specific-first mixed PII/PHI redaction, and TOCTOU-safe `dir_fd` + `O_NOFOLLOW` export confinement (`PATH_ESCAPE`) | `audit.py`, `redact.py`, `export.py`, `service.py` | M2, M3 | `verify_checkpoints.py` → `M4_audit_chain_redact_export` |
| **M5** | Legitimate clinical rounds regression (attending/resident/consult/nurse/pharmacist), dynamic compliance report reconciliation, offline Harbor empty-submit `REWARD=0` vs reference `REWARD=1`, and 16-mutant destructive verification | `service.py`, `tests/test_outputs.py`, `scripts/run_mutations.py` | M4 | `verify_checkpoints.py` → `M5_rounds_and_compliance` |

See [dependency_graph.mmd](dependency_graph.mmd) for the full directed dependency graph and [checkpoints/](checkpoints/) for individual milestone gate criteria.
