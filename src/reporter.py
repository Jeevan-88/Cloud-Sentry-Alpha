import re
import json
from src.findings import get_check_info

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

BRASS = "\033[38;2;210;170;90m"      # brand / banner / headers
RUST = "\033[38;2;150;60;40m"        # critical / high
OCHRE = "\033[38;2;165;120;55m"      # medium
TAUPE = "\033[38;2;130;120;105m"     # low
CHARCOAL = "\033[38;2;110;102;92m"   # dim text

LAVENDER = BRASS  # keeps box-drawing helper names below unchanged
SOFT_BLUE = TAUPE
MUTED_GRAY = CHARCOAL

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

SEVERITY_STYLE = {
    "CRITICAL": (RUST, "[CRITICAL]"),
    "HIGH": (RUST, "[HIGH]    "),
    "MEDIUM": (OCHRE, "[MEDIUM]  "),
    "LOW": (TAUPE, "[LOW]     "),
}

WIDTH = 76

ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def _visible_len(text):
    return len(ANSI_RE.sub("", text))


def _box_top():
    return LAVENDER + "\u256d" + "\u2500" * (WIDTH - 2) + "\u256e" + RESET


def _box_bottom():
    return LAVENDER + "\u2570" + "\u2500" * (WIDTH - 2) + "\u256f" + RESET


def _box_line(text=""):
    pad = WIDTH - 4 - _visible_len(text)
    if pad < 0:
        pad = 0
    return LAVENDER + "\u2502 " + RESET + text + " " * pad + LAVENDER + " \u2502" + RESET


# Big block-letter banner, figlet 'slant' font
BANNER_ART = r"""
   ________    ____  __  ______     _____ _______   ______________  __
  / ____/ /   / __ \/ / / / __ \   / ___// ____/ | / /_  __/ __ \ \/ /
 / /   / /   / / / / / / / / / /   \__ \/ __/ /  |/ / / / / /_/ /\  /
/ /___/ /___/ /_/ / /_/ / /_/ /   ___/ / /___/ /|  / / / / _, _/ / /
\____/_____/\____/\____/_____/   /____/_____/_/ |_/ /_/ /_/ |_| /_/
"""


def print_banner():
    print()
    print(LAVENDER + BANNER_ART + RESET)
    print(f"  {DIM}Multi-Cloud Security Auditor  \u00b7  v1.0.0{RESET}")
    print()


def _group_by_severity(findings):
    grouped = {level: [] for level in SEVERITY_ORDER}
    for finding in findings:
        info = get_check_info(finding["check_id"])
        severity = info["severity"]
        grouped.setdefault(severity, []).append({
            "resource": finding.get("resource", "unknown"),
            "info": info,
        })
    return grouped


def _print_finding_card(item, color, label):
    info = item["info"]
    print(f"  {color}\u256d\u2500{RESET} {color}{label}{RESET}  {BOLD}{info['title']}{RESET}")
    print(f"  {color}\u2502{RESET}  Resource: {item['resource']}")
    print(f"  {color}\u2502{RESET}")
    print(f"  {color}\u2502{RESET}  {DIM}Why it matters:{RESET}")
    print(f"  {color}\u2502{RESET}    {info['why_it_matters']}")
    print(f"  {color}\u2502{RESET}")
    print(f"  {color}\u2502{RESET}  {DIM}How to fix:{RESET}")
    for i, step in enumerate(info["how_to_fix"], 1):
        print(f"  {color}\u2502{RESET}    {i}. {step}")
    bottom_line = "\u2500" * (WIDTH - 4)
    print(f"  {color}\u2570{bottom_line}{RESET}")
    print()


def print_console_report(findings):
    grouped = _group_by_severity(findings)
    total = len(findings)

    print_banner()

    if total == 0:
        print(f"  {SOFT_BLUE}No issues found.{RESET}")
        print()
        return

    print(_box_top())
    print(_box_line(f"{BOLD}SCAN SUMMARY{RESET}"))
    print(_box_line(f"Total findings: {total}"))
    print(_box_bottom())
    print()

    for severity in SEVERITY_ORDER:
        items = grouped.get(severity, [])
        if not items:
            continue

        color, label = SEVERITY_STYLE[severity]
        print(f"  {color}{BOLD}{label}{RESET}  {MUTED_GRAY}({len(items)}){RESET}")
        print()
        for item in items:
            _print_finding_card(item, color, label.strip())


def generate_markdown_report(findings, output_path="sentry_report.md"):
    grouped = _group_by_severity(findings)
    total = len(findings)

    lines = ["# Cloud-Sentry-Alpha Security Report", "", f"Total findings: {total}", ""]

    if total == 0:
        lines.append("No issues found.")
    else:
        for severity in SEVERITY_ORDER:
            items = grouped.get(severity, [])
            if not items:
                continue

            lines.append(f"## {severity} ({len(items)})")
            lines.append("")

            for item in items:
                info = item["info"]
                lines.append(f"### {info['title']}")
                lines.append(f"- Resource: `{item['resource']}`")
                lines.append(f"- Why it matters: {info['why_it_matters']}")
                lines.append("- How to fix:")
                for i, step in enumerate(info["how_to_fix"], 1):
                    lines.append(f"  {i}. {step}")
                lines.append("")

    with open(output_path, "w") as f:
        f.write("\n".join(lines))

    return output_path

def generate_json_report(findings, output_path="sentry_report.json"):
    grouped = _group_by_severity(findings)
    data = {"total_findings": len(findings), "findings": []}

    for severity in SEVERITY_ORDER:
        for item in grouped.get(severity, []):
            info = item["info"]
            data["findings"].append({
                "severity": severity,
                "resource": item["resource"],
                "title": info["title"],
                "why_it_matters": info["why_it_matters"],
                "how_to_fix": info["how_to_fix"],
            })

    with open(output_path, "w") as f:
        json.dump(data, f, indent=2)

    return output_path