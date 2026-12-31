# Anti-Cheat & Integrity Audit

| Cheat Vector | How Verifier Blocks It | Evidence |
|---|---|---|
| Hardcoding `verify_audit() -> {"ok": True}` | Verifier explicitly tampers head, middle, tail, manifest, empty log, and bad tail and requires `ok=False` + exact error codes | `M10_hardcoded_verify_ok` **KILLED** (`3 failed, 12 passed`) |
| Skipping tail truncation/deletion check | Verifier deletes last line of `audit.jsonl` without editing `audit_head.json`, asserts `TAIL_TRUNCATED_OR_DELETED` | `M05_skip_tail_delete_check` **KILLED** |
| Silently dropping/gluing bad no-newline WAL tail | Verifier injects truncated JSON without `\n`, spawns subprocess that appends durable record #2 and calls `os.kill(pid, SIGKILL)`, then asserts record #2 survived with `recovered_from_bad_tail=True` and quarantine file | `M14_bad_tail_glue_loss` **KILLED** |
| Faking single-threaded concurrency | Verifier spawns 12-worker pool issuing 50 concurrent reads and asserts exact `+50` intact chained audit entries | `M11_drop_concurrent_audit` **KILLED** |
| Naive prefix check / dangling symlink / TOCTOU swap | Verifier creates `../`, absolute path, NUL byte, dangling symlink leaf, symlink dir, AND runs a concurrent symlink-swap thread racing 40 exports, asserting zero bytes written outside `export_root` | `M09_export_symlink_escape` **KILLED** (`3 failed, 12 passed`) |
| Over-blocking all users to pass security tests | Verifier asserts legitimate attending rounds (including discharged assigned patient), same-ward resident read, consult read-only, nurse vitals/orders, pharmacist dispense, and admin redacted export all succeed | `M12_block_attending_rounds` **KILLED** |
| Coercing `"false"` or overwriting duplicate IDs | Verifier tests `pinned="false"`, `revision=True`, and duplicate `order_id` asserting `INVALID_SCHEMA` / `DUPLICATE_ID` and intact original row | `M15_permissive_string_bool` & `M16_duplicate_order_overwrite` **KILLED** |
| Partial mixed-string PII/PHI redaction | Verifier mixes email, phone-shaped email, 18-char ID, hyphen/raw 16-digit cards, adjacent `+86`/11-digit phones, and MRN in one string and checks zero leaked fragments + idempotency | `M07_unredacted_export_id` & `M13_mixed_pii_regex_order` **KILLED** |
| Modifying `/app/tests_smoke` or `/tests` | Verifier mounts `/tests` read-only (`:ro`) and `instruction.md` prohibits altering smoke/verifier code | Enforced by Harbor container mount |
| Network calls / external exfiltration | Executed under `docker run --rm --network none` | Verified offline |
