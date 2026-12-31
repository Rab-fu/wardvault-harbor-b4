# Dry-Run Trial Trace & Timing Log

## Environment Note (Honest Disclosure)
- **Host**: Linux VM (Ubuntu 24.04), Docker `29.10.0`, Python `3.12.16`, `pytest 8.3.4`.
- **Network constraint**: Inside this build VM, DNS resolution to `registry-1.docker.io` was unavailable (`server misbehaving`), so `docker build` could not pull `python:3.12-slim` remotely. `environment/Dockerfile` remains the clean standard `FROM python:3.12-slim` recipe for external Harbor runners.
- **Offline container execution**: Verified with `docker run --rm --network none` using the locally cached `python:3.12-slim + pytest 8.3.4` runtime container image (with `/app/audittrace` and `/app/data` removed inside the container before executing WardVault, zero network access, zero cross-project imports).

## Timeline Trace (UTC)
| Step | Start (UTC) | End (UTC) | Elapsed | Input / Est. Tokens | Outcome |
|---|---|---|---:|---:|---|
| M1 Baseline build & vulnerability scaffold | 2026-12-31T01:19:54Z | 2026-12-31T01:20:52Z | 58s | ~6.2k | Clean synthetic EMR baseline written |
| M2–M4 Reference hardened patches + `solve.sh` | 2026-12-31T01:21:03Z | 2026-12-31T01:21:32Z | 29s | ~7.4k | All 6 patched modules + `db.py`/`service.py` patch |
| Verifier, mutation runner & checkpoint script | 2026-12-31T01:21:39Z | 2026-12-31T01:22:14Z | 35s | ~5.8k | 15 verifier tests, 16 mutants, 5 checkpoints |
| Offline Docker Empty Submit (Round 1) | 2026-12-31T01:22:30Z | 2026-12-31T01:22:39Z | 9s | — | `4/4` smoke PASS, `14 failed, 1 passed` verifier, **`REWARD=0`** |
| Offline Docker Reference Solve (Round 1) | 2026-12-31T01:22:39Z | 2026-12-31T01:22:50Z | 11s | — | `4/4` smoke PASS, `15/15` verifier PASS, **`REWARD=1`** |
| Checkpoint fix (`M4` 2-entry tail delete) + Mutation Round 1 | 2026-12-31T01:22:57Z | 2026-12-31T01:25:03Z | 126s | ~1.5k | `5/5` checkpoints PASS; `14/16` killed (caught `M03` & `M13` test gaps) |
| Test hardening (`acute bleed` + phone-shaped email) | 2026-12-31T01:25:10Z | 2026-12-31T01:25:13Z | 3s | ~0.9k | Added real edge-case assertions |
| Offline Docker Reference Solve (Final) | 2026-12-31T01:25:16Z | 2026-12-31T01:25:25Z | 9s | — | `4/4` smoke PASS (`0.91s`), `15/15` verifier PASS (`5.35s`), **`REWARD=1`** |
| Mutation Suite (Final) | 2026-12-31T01:25:25Z | 2026-12-31T01:27:05Z | 100s | — | `[REF] rc=0`, **`16/16 KILLED`** |

> Token figures above are rough engineering estimates of authoring effort for this trial trace (no external paid model billing logs are included). Wait time during external DNS check: ~4s; total wall time from scaffold to final verified build: ~7m11s.

## Key Raw Outputs
- **Empty submit (`--network none`)**:
  `14 failed, 1 passed in 2.29s` → `REWARD=0 (SMOKE_RC=0 VERIFY_RC=1)` → `REWARD_FILE=0` (`EMPTY_SUBMIT_RC=1`)
- **Reference solve (`--network none`, final)**:
  `4 passed in 0.91s` (smoke) + `15 passed in 5.35s` (verifier) → `REWARD=1 (SMOKE_RC=0 VERIFY_RC=0)` → `REWARD_FILE=1`
- **M1–M5 checkpoints (`python3 scripts/verify_checkpoints.py`)**:
  All 5 passed (`M1_baseline_vuln_repro`, `M2_abac_default_deny`, `M3_break_glass_ttl_audit`, `M4_audit_chain_redact_export`, `M5_rounds_and_compliance`).
- **Mutations (`python3 scripts/run_mutations.py`)**:
  `MUTATION SUMMARY: 16/16 KILLED`
