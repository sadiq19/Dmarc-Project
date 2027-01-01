"""DMARC checks based on RFC 9989, plus the older pct tag from RFC 7489."""
import re

from .dns import DnsLookupError, resolve_txt
from .models import CheckResult, Finding, unknown

VERSION = re.compile(r"^[vV][ \t]*=[ \t]*DMARC1[ \t]*(?:;|$)")
ATTEMPT = re.compile(r"\bv\W*dmarc1(?!\d)", re.IGNORECASE)
POLICIES = ("none", "quarantine", "reject")
MAILTO = re.compile(r"mailto:[^@\s]+@[^@\s]+$", re.IGNORECASE)


def tag_pairs(record: str) -> list[tuple[str, str]]:
    items = (item.partition("=") for item in record.split(";"))
    return [(key.strip().lower(), value.strip()) for key, equals, value in items if equals]


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for key, value in tag_pairs(record):
        tags.setdefault(key, value)
    return tags


def dmarc_records(name: str, resolver=None) -> list[str]:
    return [record for record in resolve_txt(f"_dmarc.{name}", resolver) if VERSION.match(record)]


def find_parent_record(domain: str, resolver=None) -> tuple[str, str] | None:
    """Find the record of the organisation, or else the registry, with the DNS tree walk.

    The highest domain with a record wins, unless a psd tag says where to stop.
    Names with several records are skipped. See RFC 9989 section 4.10.
    """
    labels = domain.split(".")
    found = None
    for start in range(max(1, len(labels) - 7), len(labels)):
        name = ".".join(labels[start:])
        records = dmarc_records(name, resolver)
        if len(records) != 1:
            continue
        boundary = parse_tags(records[0]).get("psd", "u").lower()
        if boundary == "y":  # The organisation is the name right below this one.
            organisation = ".".join(labels[start - 1:])
            return found if found and found[0] == organisation else (name, records[0])
        found = (name, records[0])
        if boundary == "n":
            return found
    return found


def analyze(domain: str, resolver=None) -> CheckResult:
    try:
        return _analyze(domain, resolver)
    except DnsLookupError as exc:
        return unknown("DMARC_UNKNOWN", exc)


def _analyze(domain: str, resolver) -> CheckResult:
    texts = resolve_txt(f"_dmarc.{domain}", resolver)
    records = [text for text in texts if VERSION.match(text)]
    attempts = [] if records else [text for text in texts if ATTEMPT.search(text)]
    source = (domain, records[0]) if len(records) == 1 else find_parent_record(domain, resolver)

    # Receivers ignore these records. That is serious unless a parent record takes over.
    findings = []
    severity = "medium" if source else "high"
    if len(records) > 1:
        findings.append(Finding(severity, "DMARC_MULTIPLE", "Multiple DMARC records were found, so all of them are ignored."))
    if attempts:
        findings.append(Finding(severity, "DMARC_RECORD_INVALID", "The record is ignored because it does not start with v=DMARC1 followed by a semicolon."))
    if not source:
        if findings:
            return CheckResult("fail", " | ".join(records or attempts), findings, state="invalid")
        return CheckResult("fail", findings=[Finding("high", "DMARC_MISSING", "No DMARC record was found.")])

    owner, record = source
    tags = parse_tags(record)
    policy = tags.get("p", "").lower()
    if owner != domain:
        policy = tags.get("sp", policy).lower()
        findings.append(Finding("info", "DMARC_INHERITED", f"The policy comes from {owner}."))

    keys = [key for key, _ in tag_pairs(record)]
    repeated = sorted({key for key in keys if keys.count(key) > 1})
    if repeated:
        findings.append(Finding(
            "high" if {"p", "sp"} & set(repeated) else "medium", "DMARC_DUPLICATE_TAG",
            f"The record repeats {', '.join(repeated)}, so receivers can ignore all of it.",
        ))

    wrong = [tag for tag in ("p", "sp", "np") if tags.get(tag, "none").lower() not in POLICIES]
    if wrong:
        findings.append(Finding("high", "DMARC_POLICY_INVALID", f"DMARC blocks nothing, because the value of {wrong[0]} is invalid."))
    elif "p" not in tags:
        findings.append(Finding("high", "DMARC_POLICY_MISSING", "DMARC blocks nothing, because p is missing. That counts as p=none."))
    elif policy == "none":
        findings.append(Finding("high", "DMARC_POLICY_NONE", "DMARC does not enforce message rejection or quarantine."))
    else:
        findings += enforcement_findings(policy, tags)

    addresses = [address.strip() for address in tags.get("rua", "").split(",") if address.strip()]
    if not addresses:
        findings.append(Finding("low", "DMARC_REPORTING_MISSING", "Aggregate reporting address (rua) is not configured."))
    elif not any(MAILTO.match(address) for address in addresses):
        findings.append(Finding("low", "DMARC_REPORTING_INVALID", "The reporting address (rua) must look like mailto:name@example.com."))

    if tags.get("aspf", "r").lower() not in ("r", "s"):
        findings.append(Finding("low", "DMARC_ASPF_INVALID", "SPF alignment mode is invalid."))
    if tags.get("adkim", "r").lower() not in ("r", "s"):
        findings.append(Finding("low", "DMARC_ADKIM_INVALID", "DKIM alignment mode is invalid."))

    if wrong or repeated:
        return CheckResult("fail", record, findings, state="invalid")
    problems = [finding for finding in findings if finding.severity != "info"]
    return CheckResult("warning" if problems else "pass", record, findings)


def enforcement_findings(policy: str, tags: dict[str, str]) -> list[Finding]:
    """What weakens a policy of quarantine or reject."""
    findings = []
    if policy == "quarantine":
        findings.append(Finding("low", "DMARC_POLICY_QUARANTINE", "Failing mail goes to spam. p=reject would block it."))

    if tags.get("t", "n").lower() == "y":
        if policy == "quarantine":
            findings.append(Finding("high", "DMARC_TEST_MODE", "t=y turns p=quarantine into no enforcement."))
        else:
            findings.append(Finding("medium", "DMARC_TEST_MODE", "t=y turns p=reject into quarantine."))

    pct = tags.get("pct", "100")
    if not re.fullmatch(r"[0-9]{1,3}", pct) or int(pct) > 100:
        findings.append(Finding("medium", "DMARC_PCT_INVALID", "DMARC pct value is invalid."))
    elif int(pct) < 100:
        # Under RFC 7489, mail that is not selected gets the policy one level below.
        fallback = "quarantined" if policy == "reject" else "delivered as usual"
        findings.append(Finding(
            "high" if int(pct) == 0 and policy == "quarantine" else "medium", "DMARC_PCT_PARTIAL",
            f"Mail servers that follow the older standard apply p={policy} to only {int(pct)}% of messages. The rest is {fallback}.",
        ))
    return findings
