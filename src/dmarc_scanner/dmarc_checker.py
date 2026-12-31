"""DMARC checks based on RFC 9989, plus the older pct tag from RFC 7489."""
import re

from .dns import resolve_txt
from .models import CheckResult, Finding

VERSION = re.compile(r"^v\s*=\s*DMARC1\s*(?:;|$)")


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for item in record.split(";"):
        key, equals, value = item.partition("=")
        if equals:
            tags.setdefault(key.strip().lower(), value.strip())
    return tags


def dmarc_records(name: str, resolver=None) -> list[str]:
    return [record for record in resolve_txt(f"_dmarc.{name}", resolver) if VERSION.match(record)]


def find_parent_record(domain: str, resolver=None) -> tuple[str, str] | None:
    """Find the organisation's record with the DNS tree walk in RFC 9989.

    The highest domain with a record wins, unless a record says where to stop.
    """
    labels = domain.split(".")
    found = None
    for start in range(max(1, len(labels) - 7), len(labels)):
        name = ".".join(labels[start:])
        records = dmarc_records(name, resolver)
        if len(records) != 1:
            continue
        boundary = parse_tags(records[0]).get("psd", "u").lower()
        if boundary == "y" and found:
            return found  # A registry's record. The organisation is below it.
        found = (name, records[0])
        if boundary in ("y", "n"):
            return found
    return found


def analyze(domain: str, resolver=None) -> CheckResult:
    records = dmarc_records(domain, resolver)
    if len(records) > 1:
        return CheckResult(
            status="fail",
            record=records[0],
            findings=[Finding("high", "DMARC_MULTIPLE", "Multiple DMARC records were found.")],
        )
    source = (domain, records[0]) if records else find_parent_record(domain, resolver)
    if not source:
        return CheckResult(
            status="fail",
            findings=[Finding("high", "DMARC_MISSING", "No DMARC record was found.")],
        )

    owner, record = source
    tags = parse_tags(record)
    findings = []
    policy = tags.get("p", "").lower()
    if owner != domain:
        policy = tags.get("sp", policy).lower()
        findings.append(Finding("info", "DMARC_INHERITED", f"The policy comes from {owner}."))

    if policy == "none":
        findings.append(Finding("high", "DMARC_POLICY_NONE", "DMARC does not enforce message rejection or quarantine."))
    elif policy == "quarantine":
        findings.append(Finding("low", "DMARC_POLICY_QUARANTINE", "Failing mail goes to spam. p=reject would block it."))
    elif policy != "reject":
        findings.append(Finding("high", "DMARC_POLICY_INVALID", "DMARC policy is missing or invalid."))

    if policy in ("quarantine", "reject"):
        if tags.get("t", "n").lower() == "y":
            if policy == "quarantine":
                findings.append(Finding("high", "DMARC_TEST_MODE", "t=y turns p=quarantine into no enforcement."))
            else:
                findings.append(Finding("medium", "DMARC_TEST_MODE", "t=y turns p=reject into quarantine."))
        pct = tags.get("pct", "100")
        if not pct.isdigit() or int(pct) > 100:
            findings.append(Finding("medium", "DMARC_PCT_INVALID", "DMARC pct value is invalid."))
        elif int(pct) < 100:
            findings.append(Finding(
                "high" if int(pct) == 0 else "medium", "DMARC_PCT_PARTIAL",
                f"Mail servers that follow the older standard apply DMARC to only {int(pct)}% of messages.",
            ))

    addresses = [address.strip() for address in tags.get("rua", "").split(",") if address.strip()]
    if not addresses:
        findings.append(Finding("low", "DMARC_REPORTING_MISSING", "Aggregate reporting address (rua) is not configured."))
    elif not any(re.match(r"mailto:[^@\s]+@[^@\s]+$", address, re.IGNORECASE) for address in addresses):
        findings.append(Finding("low", "DMARC_REPORTING_INVALID", "The reporting address (rua) must look like mailto:name@example.com."))

    if tags.get("aspf", "r").lower() not in ("r", "s"):
        findings.append(Finding("low", "DMARC_ASPF_INVALID", "SPF alignment mode is invalid."))
    if tags.get("adkim", "r").lower() not in ("r", "s"):
        findings.append(Finding("low", "DMARC_ADKIM_INVALID", "DKIM alignment mode is invalid."))

    problems = [finding for finding in findings if finding.severity != "info"]
    return CheckResult(status="warning" if problems else "pass", record=record, findings=findings)
