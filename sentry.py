import argparse
import sys
from src.main import run_sentinel

def confirm_auto_heal():
    warning_box = """
  \033[38;2;150;60;40m\u256d\u2500 WARNING \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u256e\033[0m
  \033[38;2;150;60;40m\u2502\033[0m  --auto-heal will make LIVE changes to your cloud account.
  \033[38;2;150;60;40m\u2502\033[0m  This includes modifying security groups and S3 buckets.
  \033[38;2;150;60;40m\u2502\033[0m  This cannot be automatically undone.
  \033[38;2;150;60;40m\u2570\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u256f\033[0m
"""
    print(warning_box)
    answer = input("  Type 'yes' to proceed, anything else to cancel: ").strip().lower()
    return answer == "yes"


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
    parser.add_argument(
        "--yes", action="store_true",
        help="Skip the interactive confirmation prompt (for CI/automation use)"
    )

    args = parser.parse_args()

    if args.auto_heal and not args.yes:
        if not confirm_auto_heal():
            print("\n  Cancelled. No changes were made.\n")
            sys.exit(0)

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