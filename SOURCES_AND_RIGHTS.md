# Sources, Provenance & Rights Declaration

## Ownership & Originality
- **Project**: `WardVault` (`wardvault-emr-security-b4`, ClawHunt order `#17200`)
- **Author**: `Rab-fu / antigravity-cloud`
- **Origin**: 100% original synthetic engineering benchmark created specifically for medical EMR security hardening and compliance evaluation. It is **not** derived by stripping code from an open-source repository.

## Synthetic Data & Zero-PII/PHI Statement
- Every staff record (`DR-*`, `RN-*`, `PHARM-*`, `ADMIN-*`), patient record (`SYN-P001`–`SYN-P005`), MRN (`SYN-MRN-*`), medication name (`SynthBlock-A`, etc.), phone number, email (`@example.invalid`), ID string, and non-Luhn placeholder card block is **100% fabricated** and generated deterministically in `environment/wardvault/seed.py`.
- Source code and unit tests assemble synthetic PII-shaped test tokens programmatically rather than embedding literal personal contact strings.
- Zero real production records, zero hospital HIS/LIS data, zero real patient PHI/PII, zero API keys, and zero valid credentials appear anywhere in this repository.
- This package is strictly an offline software-security benchmark and does **not** constitute medical advice or official HIPAA/MLPS certification.

## Licensing & AI Training Rights
- **Code** (`environment/wardvault/`, `environment/tests_smoke/`, `solution/`, `tests/`, `scripts/`): **MIT License** ([LICENSE](LICENSE)).
- **Documentation, synthetic fixtures, milestone specs, and verification reports** (`instruction.md`, `docs/`, `README.md`, logs): **CC0 1.0 Universal** ([DATA_LICENSE](DATA_LICENSE)).
- Both licenses explicitly authorize:
  - AI model training, fine-tuning, and RL/agent evaluation;
  - Derivative rewriting, format conversion, and redistribution;
  - Automated offline execution and commercial benchmarking.

## Third-Party Runtime Dependencies
| Dependency | Version | License | Purpose |
|---|---|---|---|
| Python | 3.12 (`python:3.12-slim`) | PSF License | Runtime interpreter (app uses stdlib only) |
| pytest | `8.3.4` | MIT | Baseline smoke and verifier test runner |
