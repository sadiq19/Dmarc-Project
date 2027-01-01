import argparse
import json
import sys
from pathlib import Path

from .report import archive_scans
from .scanner import make_resolver, scan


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


def printable(text: str) -> str:
    """Show control characters as codes, so DNS text cannot control the terminal."""
    return "".join(char if char.isprintable() else f"\\x{ord(char):02x}" for char in text)


def text_report(result: dict) -> str:
    lines = [f"Domain: {printable(result['domain'])}"]
    if result["state"] != "ok":
        return "\n".join(lines + [f"Result: {result['state']}", f"Reason: {printable(result['reason'])}"])
    score = "no score" if result["risk_score"] is None else f"{result['risk_score']}/100"
    lines.append(f"Risk: {result['risk_level']} ({score})")
    unchecked = [name.upper() for name, check in result["checks"].items() if check["state"] == "unknown"]
    if unchecked:
        lines.append(f"Incomplete: {', '.join(unchecked)} is unknown")
    for name, check in result["checks"].items():
        lines.append(f"\n{name.upper()}: {check['state']} ({check['status']})")
        if check["record"]:
            lines.append(f"  Record: {printable(check['record'])}")
        for finding in check["findings"]:
            lines.append(f"  [{finding['severity'].upper()}] {finding['code']} - {printable(finding['message'])} ({finding['rule']})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.timeout <= 0:
        print("error: --timeout must be greater than zero", file=sys.stderr)
        return 2
    try:
        make_resolver(args.resolver, args.timeout)
    except ValueError:
        print("error: --resolver must be an IP address", file=sys.stderr)
        return 2

    results = []
    for domain in args.domains:
        result = scan(domain, args.resolver, args.timeout, args.dkim_selector or None)
        results.append(result)
        if result["state"] != "ok":
            print(f"error: {printable(domain)}: {printable(result['reason'])}", file=sys.stderr)

    exit_code = 0 if any(result["state"] == "ok" for result in results) else 2
    if not args.no_report:
        try:
            print(f"Local report updated: {archive_scans(results)}", file=sys.stderr)
        except (OSError, ValueError) as exc:  # Still show the results.
            print(f"error: could not update local report archive: {exc}", file=sys.stderr)
            exit_code = 2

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
    return exit_code
