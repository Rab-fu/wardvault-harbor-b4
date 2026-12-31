"""Command-line interface for WardVault."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import WardVaultError
from .service import WardVaultService


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wardvault", description="WardVault synthetic EMR CLI")
    parser.add_argument("--data-dir", default="/app/data/runtime", help="Runtime data directory")
    parser.add_argument("--export-root", default="/app/data/exports", help="Allowed export root directory")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Seed synthetic hospital data")

    p_read = sub.add_parser("read-patient", help="Read patient chart")
    p_read.add_argument("--actor", required=True)
    p_read.add_argument("--patient", required=True)

    p_bg = sub.add_parser("break-glass", help="Request emergency break-glass access")
    p_bg.add_argument("--actor", required=True)
    p_bg.add_argument("--patient", required=True)
    p_bg.add_argument("--reason", required=True)
    p_bg.add_argument("--ttl", type=int, default=900)

    p_exp = sub.add_parser("export", help="Export redacted summary")
    p_exp.add_argument("--actor", required=True)
    p_exp.add_argument("--path", required=True)

    sub.add_parser("verify-audit", help="Verify audit ledger integrity")
    sub.add_parser("compliance-report", help="Generate compliance reconciliation report")

    args = parser.parse_args(argv)
    svc = WardVaultService(Path(args.data_dir), Path(args.export_root))
    try:
        if args.command == "init":
            out = svc.seed_defaults()
        elif args.command == "read-patient":
            out = svc.read_patient(args.actor, args.patient)
        elif args.command == "break-glass":
            out = svc.request_break_glass(args.actor, args.patient, args.reason, ttl_seconds=args.ttl)
        elif args.command == "export":
            out = svc.export_summary(args.actor, args.path)
        elif args.command == "verify-audit":
            out = svc.verify_audit()
        elif args.command == "compliance-report":
            out = svc.compliance_report()
        else:
            return 2
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    except WardVaultError as exc:
        print(json.dumps({"error": exc.to_dict()}, ensure_ascii=False), file=sys.stderr)
        return 1
    finally:
        svc.close()


if __name__ == "__main__":
    raise SystemExit(main())
