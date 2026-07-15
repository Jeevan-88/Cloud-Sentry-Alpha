import argparse
import sys
from src.main import run_sentinel


def main():
    parser = argparse.ArgumentParser(
        prog="sentry",
        description="Cloud-Sentry-Alpha: Multi-Cloud Security Auditor"
    )
    parser.add_argument(
        "--provider", choices=["aws", "gcp", "azure", "all"],
        default="all", help="Which cloud provider to scan (default: all)"
    )
    parser.add_argument(
        "--dry-run", action="store_true", default=None,
        help="Force dry-run mode (scan only, no fixes applied)"
    )
    parser.add_argument(
        "--auto-heal", action="store_true", default=None,
        help="Allow automatic remediation (overrides dry-run default)"
    )
    parser.add_argument(
        "--output", choices=["console", "json", "markdown"],
        default="console", help="Report output format (default: console)"
    )

    args = parser.parse_args()

    dry_run_override = None
    if args.dry_run:
        dry_run_override = True
    elif args.auto_heal:
        dry_run_override = False

    score, findings = run_sentinel(
        provider=args.provider,
        dry_run_override=dry_run_override,
        output=args.output,
    )

    sys.exit(0 if score >= 70 else 1)


if __name__ == "__main__":
    main()