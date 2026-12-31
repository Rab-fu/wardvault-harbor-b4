# Destructive Mutation Testing Report (`scripts/run_mutations.py`)

Executed on **2026-12-31T01:25–01:27Z** against isolated temporary copies of the hardened reference codebase.
Every single mutation injects a realistic security, integrity, crash-recovery, schema, or regression bypass.

- **Reference (unmutated) sanity check**: `[REF] rc=0 | 15 passed in 4.78s`
- **Summary**: **`16/16 KILLED`**

| # | Mutant | Targeted Defect / Bypass | Exit Code | Result | Raw Summary |
|---:|---|---|---:|---|---|
| 1 | `M01_default_allow` | Unknown action fallback flipped to `DEFAULT_ALLOW` | 1 | **KILLED** | `1 failed, 14 passed in 5.05s` |
| 2 | `M02_skip_department_check` | Cross-department clinical read permitted | 1 | **KILLED** | `4 failed, 11 passed in 5.06s` |
| 3 | `M03_empty_break_glass_reason` | `MIN_REASON_LEN` check disabled | 1 | **KILLED** | `1 failed, 14 passed in 5.09s` |
| 4 | `M04_ignore_break_glass_ttl` | Break-glass expiry check disabled | 1 | **KILLED** | `1 failed, 14 passed in 4.98s` |
| 5 | `M05_skip_tail_delete_check` | Manifest `count/head_seq/head_hash` tail check disabled | 1 | **KILLED** | `1 failed, 14 passed in 5.02s` |
| 6 | `M06_skip_mid_tamper_check` | SHA-256 `entry_hash` recomputation check disabled | 1 | **KILLED** | `1 failed, 14 passed in 4.94s` |
| 7 | `M07_unredacted_export_id` | National ID redaction removed | 1 | **KILLED** | `1 failed, 14 passed in 5.59s` |
| 8 | `M08_nurse_write_rx` | Nurse role granted `order:write_rx` | 1 | **KILLED** | `1 failed, 14 passed in 4.93s` |
| 9 | `M09_export_symlink_escape` | `dir_fd + O_NOFOLLOW` reverted to naive `os.path.join` | 1 | **KILLED** | `3 failed, 12 passed in 4.83s` |
| 10 | `M10_hardcoded_verify_ok` | `verify_audit()` hardcoded to return `ok=True` | 1 | **KILLED** | `3 failed, 12 passed in 4.41s` |
| 11 | `M11_drop_concurrent_audit` | Thread/process append lock removed under 50-thread burst | 1 | **KILLED** | `1 failed, 14 passed in 4.21s` |
| 12 | `M12_block_attending_rounds` | Legitimate assigned attending doctor blocked | 1 | **KILLED** | `1 failed, 14 passed in 4.92s` |
| 13 | `M13_mixed_pii_regex_order` | Phone regex run before email regex (leaks partial email domain) | 1 | **KILLED** | `1 failed, 14 passed in 4.93s` |
| 14 | `M14_bad_tail_glue_loss` | Bad-tail no-newline quarantine disabled before append | 1 | **KILLED** | `1 failed, 14 passed in 4.87s` |
| 15 | `M15_permissive_string_bool` | Strict `isinstance(..., bool)` replaced with `bool(val)` | 1 | **KILLED** | `1 failed, 14 passed in 5.22s` |
| 16 | `M16_duplicate_order_overwrite` | `INSERT INTO orders` reverted to `INSERT OR REPLACE` | 1 | **KILLED** | `1 failed, 14 passed in 5.22s` |

Machine-readable log: [mutation_results.json](mutation_results.json).
Note: During the first mutation pass (`14/16`), `M03` and `M13` survived, revealing two real coverage gaps (no short non-placeholder reason `<12` chars; no phone-shaped email token in the mixed-PII combo). Both tests in `tests/test_outputs.py` were strengthened before re-running to achieve **`16/16 KILLED`**.
