"""Render findings and validation evidence as Markdown."""

from pathlib import Path
from datetime import datetime, timezone


def write_markdown_report(findings: list[dict], results: list[dict], output: str | Path) -> Path:
    output_path = Path(output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    lines = [
        "# VulnVerify Assessment Report",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "> This report contains triage data and non-invasive HTTP header observations. "
        "It does not establish exploitability.",
        "",
        "## Summary",
        "",
        f"- Imported findings: **{len(findings)}**",
        f"- Validation results: **{len(results)}**",
        "",
        "## Findings",
        "",
    ]

    result_by_id = {result["finding_id"]: result for result in results}

    for finding in findings:
        result = result_by_id.get(finding["id"])
        lines.extend([
            f"### {finding['id']} — {finding['type']}",
            "",
            f"- Severity: **{finding['severity']}**",
            f"- Scanner status: {finding['status']}",
            f"- Target: `{finding['url']}`",
            f"- Description: {finding['description'] or 'Not provided'}",
            "",
        ])

        if result:
            lines.extend([
                f"**Validation status:** {result['status']}",
                f"**Check:** {result['check_type']}",
                f"**HTTP status:** {result['http_status'] if result['http_status'] is not None else 'Unavailable'}",
                "",
                "#### Observations",
                "",
            ])
            if result["observations"]:
                lines.append("| Check | Result | Observed value |")
                lines.append("|---|---|---|")
                for item in result["observations"]:
                    value = item["observed_value"].replace("|", "\\|") or "—"
                    lines.append(f"| {item['check']} | {item['result']} | {value} |")
            else:
                lines.append("No header observations were collected.")
            lines.extend(["", "#### Limitations", ""])
            lines.extend([f"- {item}" for item in result["limitations"]])
            lines.append("")
        else:
            lines.extend(["Validation: **Not run**", ""])

    output_path.write_text("\n".join(lines), encoding="utf-8")
    return output_path
