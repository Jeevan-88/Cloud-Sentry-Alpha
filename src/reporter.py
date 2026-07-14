from src.findings import get_check_info

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

SEVERITY_LABELS = {
    "CRITICAL": "[CRITICAL]",
    "HIGH": "[HIGH]    ",
    "MEDIUM": "[MEDIUM]  ",
    "LOW": "[LOW]     ",
}

LINE = "-" * 70
DOUBLE_LINE = "=" * 70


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


def print_console_report(findings):
    grouped = _group_by_severity(findings)
    total = len(findings)

    print()
    print(DOUBLE_LINE)
    print("CLOUD-SENTRY-ALPHA SECURITY REPORT")
    print(DOUBLE_LINE)
    print(f"Total findings: {total}")
    print()

    if total == 0:
        print("No issues found.")
        print(DOUBLE_LINE)
        return

    for severity in SEVERITY_ORDER:
        items = grouped.get(severity, [])
        if not items:
            continue

        print(LINE)
        print(f"{SEVERITY_LABELS[severity]} ({len(items)})")
        print(LINE)

        for item in items:
            info = item["info"]
            print()
            print(f"  Resource : {item['resource']}")
            print(f"  Issue    : {info['title']}")
            print()
            print("  Why it matters:")
            print(f"    {info['why_it_matters']}")
            print()
            print("  How to fix:")
            for i, step in enumerate(info["how_to_fix"], 1):
                print(f"    {i}. {step}")
            print()

    print(DOUBLE_LINE)


def generate_markdown_report(findings, output_path="sentry_report.md"):
    grouped = _group_by_severity(findings)
    total = len(findings)

    lines = [f"# Cloud-Sentry-Alpha Security Report", "", f"Total findings: {total}", ""]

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