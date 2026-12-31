# WardVault — Medical EMR Security Hardening & Compliance Remediation (Harbor B4)

`WardVault` (`wardvault-emr-security-b4`, ClawHunt order `#17200`) is a **100% original, offline, zero-PII/PHI Harbor benchmark environment** simulating security hardening of a synthetic Electronic Medical Record backend across five interdependent milestones.

## What Is Included
- `task.toml` — Harbor v1.0 task manifest (`hard`, `ultra_long_horizon`, `network = false`, MIT + CC0-1.0)
- `instruction.md` — Contract and constraints for all 5 security milestones (no answer leaks)
- `environment/` — Offline Docker recipe (`FROM python:3.12-slim`, pinned `pytest==8.3.4`), vulnerable baseline `/app/wardvault`, and `tests_smoke/test_baseline_smoke.py`
- `solution/` — Deterministic reference hardening solution (`solve.sh` + `patches/*.py`)
- `tests/` — Independent 15-test Harbor verifier (`test_outputs.py` + `test.sh` writing `/logs/verifier/reward.txt`)
- `scripts/verify_checkpoints.py` — Executable M1–M5 milestone checkpoint runner
- `scripts/run_mutations.py` — 16-mutant destructive mutation suite
- `docs/` — Milestone breakdown (`milestones.md`), Mermaid DAG (`dependency_graph.mmd`), per-milestone specs (`checkpoints/M1.md`–`M5.md`), mutation report (`mutation_report.md` + `mutation_results.json`), dry-run trace (`dry_run_trace.md`), and anti-cheat audit (`anti_cheat_audit.md`)
- `LICENSE` (MIT), `DATA_LICENSE` (CC0-1.0), `SOURCES_AND_RIGHTS.md`

## Verified Results (2026-12-31 UTC)
| Check | Command / Mode | Result |
|---|---|---|
| Empty submit (offline Docker) | `docker run --rm --network none ... bash /tests/test.sh` | `SMOKE_RC=0` (`4 passed`), `VERIFY_RC=1` (`14 failed, 1 passed in 2.29s`), **`REWARD=0`** |
| Reference solve (offline Docker) | `docker run --rm --network none ... bash -c "bash /solution/solve.sh && bash /tests/test.sh"` | `SMOKE_RC=0` (`4 passed in 0.91s`), `VERIFY_RC=0` (`15 passed in 5.35s`), **`REWARD=1`** |
| M1–M5 checkpoints | `python3 scripts/verify_checkpoints.py` | **`5/5 PASS`** |
| Destructive mutations | `python3 scripts/run_mutations.py` | **`16/16 KILLED`** (`[REF] rc=0 | 15 passed in 4.78s`) |

## Quick Reproduction
```bash
# Standard Harbor build (requires registry access for python:3.12-slim)
docker build -t wardvault-harbor-b4:1.0.0 environment

# Empty submit (expected REWARD=0)
docker run --rm --network none \
  -v "$(pwd)/tests:/tests:ro" \
  wardvault-harbor-b4:1.0.0 bash /tests/test.sh

# Reference solve (expected REWARD=1)
docker run --rm --network none \
  -v "$(pwd)/solution:/solution:ro" \
  -v "$(pwd)/tests:/tests:ro" \
  wardvault-harbor-b4:1.0.0 bash -c "bash /solution/solve.sh && bash /tests/test.sh"

# Checkpoints & 16-mutant suite
python3 scripts/verify_checkpoints.py
python3 scripts/run_mutations.py
```

## Licensing & Zero-PII Statement
Code is licensed under **MIT** ([LICENSE](LICENSE)); docs, synthetic fixtures, schemas, and verification reports are dedicated under **CC0 1.0 Universal** ([DATA_LICENSE](DATA_LICENSE)) explicitly permitting AI training, evaluation, and derivative rewriting. See [SOURCES_AND_RIGHTS.md](SOURCES_AND_RIGHTS.md).
