"""VulnVerify command-line entry point."""

import argparse
import sys

from core.parser import load_findings, FindingInputError
from core.scope import load_scope, ScopeError, ensure_in_scope
from core.validator import validate_finding
from core.reporter import write_markdown_report


def build_parser():
    parser = argparse.ArgumentParser(
        description="VulnVerify: evidence-first vulnerability triage and safe validation."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser("validate", help="Validate findings with safe HTTP checks.")
    validate.add_argument("--findings", required=True, help="Path to scanner findings JSON.")
    validate.add_argument("--scope", required=True, help="Path to explicit scope JSON.")
    validate.add_argument("--output", default="reports/latest.md", help="Markdown report path.")
    validate.add_argument("--dry-run", action="store_true", help="Check scope without making requests.")

    summary = subparsers.add_parser("summary", help="Summarise imported findings.")
    summary.add_argument("--findings", required=True, help="Path to scanner findings JSON.")

    return parser


def main():
    args = build_parser().parse_args()

    try:
        findings = load_findings(args.findings)

        if args.command == "summary":
            print(f"Imported {len(findings)} finding(s).")
            for finding in findings:
                print(
                    f"- [{finding['severity']}] {finding['id']}: "
                    f"{finding['type']} — {finding['url']}"
                )
            return 0

        allowed_hosts, timeout = load_scope(args.scope)
        results = []

        for finding in findings:
            try:
                host = ensure_in_scope(finding["url"], allowed_hosts)
            except ScopeError as exc:
                results.append({
                    "finding_id": finding["id"],
                    "target": finding["url"],
                    "status": "Out of Scope",
                    "check_type": "Not run",
                    "http_status": None,
                    "observations": [],
                    "evidence": [],
                    "limitations": [str(exc)],
                })
                print(f"[-] {finding['id']}: {exc}")
                continue

            if args.dry_run:
                print(f"[DRY RUN] {finding['id']}: {host} is in scope; no request sent.")
                results.append({
                    "finding_id": finding["id"],
                    "target": finding["url"],
                    "status": "Dry Run",
                    "check_type": "Not run",
                    "http_status": None,
                    "observations": [],
                    "evidence": [],
                    "limitations": ["Dry-run mode: no network request was sent."],
                })
            else:
                print(f"[+] Checking {finding['id']} on {host} (safe GET/header inspection)")
                results.append(validate_finding(finding, allowed_hosts, timeout))

        report_path = write_markdown_report(findings, results, args.output)
        print(f"\n[+] Report written to: {report_path}")
        return 0

    except (FindingInputError, ScopeError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
