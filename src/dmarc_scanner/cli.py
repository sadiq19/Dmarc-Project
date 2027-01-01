import argparse
import json
import sys
from pathlib import Path

from .report import archive_scans
from .scanner import scan_domain


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check SPF, DKIM, and DMARC records for one or more domains."
    )
    parser.add_argument("domains", nargs="+", help="Fully qualified domain names.")
    parser.add_argument(
        "--dkim-selector",
        action="append",
        default=[],
        help="DKIM selector to check. May be supplied more than once.",
    )
    parser.add_argument(
        "--resolver",
        default="8.8.8.8",
        help="DNS resolver IP address (default: 8.8.8.8).",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="DNS timeout in seconds.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", type=Path, help="Write the report to this file.")
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Do not store scan results in the local reports archive.",
    )
    return parser


def text_report(result: dict) -> str:
    lines = [
        f"Domain: {result['domain']}",
        f"Risk: {result['risk_level']} ({result['risk_score']}/100)",
    ]
    for name, check in result["checks"].items():
        lines.append(f"\n{name.upper()}: {check['status']}")
        if check["record"]:
            lines.append(f"  Record: {check['record']}")
        for finding in check["findings"]:
            lines.append(f"  [{finding['severity'].upper()}] {finding['code']} - {finding['message']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.timeout <= 0:
        print("error: --timeout must be greater than zero", file=sys.stderr)
        return 2

    results = []
    for domain in args.domains:
        try:
            results.append(
                scan_domain(
                    domain,
                    resolver=args.resolver,
                    timeout=args.timeout,
                    dkim_selectors=args.dkim_selector or None,
                )
            )
        except (ValueError, OSError) as exc:
            print(f"error: {domain}: {exc}", file=sys.stderr)

    if not results:
        return 2

    if not args.no_report:
        try:
            report_path = archive_scans(results)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: could not update local report archive: {exc}", file=sys.stderr)
            return 2
        print(f"Local report updated: {report_path}", file=sys.stderr)

    payload = results[0] if len(results) == 1 else {"domains": results}
    rendered = (
        json.dumps(payload, indent=2)
        if args.format == "json"
        else "\n\n".join(text_report(result) for result in results)
    )

    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: could not write report: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)
    return 0
