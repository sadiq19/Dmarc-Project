from .dns import resolve_txt
from .models import CheckResult, Finding


def find_records(domain: str, resolver=None) -> tuple[str, list[str]]:
    """Look for DMARC at the domain, then at each parent domain.

    A subdomain without its own record follows the policy of its parent.
    """
    labels = domain.split(".")
    names = [domain] + [".".join(labels[i:]) for i in range(max(1, len(labels) - 7), len(labels) - 1)]
    for name in names:
        records = resolve_txt(f"_dmarc.{name}", resolver)
        found = [record for record in records if record.lower().startswith("v=dmarc1")]
        if found:
            return name, found
    return domain, []


def analyze(domain: str, resolver=None) -> CheckResult:
    source, dmarc_records = find_records(domain, resolver)

    if not dmarc_records:
        return CheckResult(
            status="fail",
            findings=[Finding("high", "DMARC_MISSING", "No DMARC record was found.")],
        )
    if len(dmarc_records) > 1:
        return CheckResult(
            status="fail",
            record=dmarc_records[0],
            findings=[Finding("high", "DMARC_MULTIPLE", "Multiple DMARC records were found.")],
        )

    record = dmarc_records[0]
    tags = {}
    for item in record.split(";"):
        item = item.strip()
        if "=" in item:
            key, value = item.split("=", 1)
            tags[key.strip().lower()] = value.strip().lower()

    findings = []
    policy = tags.get("p")
    if source != domain:
        policy = tags.get("sp", policy)
        findings.append(Finding("info", "DMARC_INHERITED", f"The policy comes from {source}."))
    if policy == "none":
        findings.append(Finding("high", "DMARC_POLICY_NONE", "DMARC does not enforce message rejection or quarantine."))
    elif policy == "quarantine":
        findings.append(Finding("low", "DMARC_POLICY_QUARANTINE", "Failing mail goes to spam. p=reject would block it."))
    elif policy != "reject":
        findings.append(Finding("high", "DMARC_POLICY_INVALID", "DMARC policy is missing or invalid."))

    if tags.get("t") == "y" and policy in ("quarantine", "reject"):
        findings.append(Finding("medium", "DMARC_TEST_MODE", "t=y asks receivers to apply a weaker policy than the record says."))

    pct = tags.get("pct", "100")
    try:
        pct_value = int(pct)
        if not 0 <= pct_value <= 100:
            raise ValueError
    except ValueError:
        findings.append(Finding("medium", "DMARC_PCT_INVALID", "DMARC pct value is invalid."))
    else:
        if pct_value < 100:
            findings.append(Finding("medium", "DMARC_PCT_PARTIAL", f"DMARC applies to only {pct_value}% of messages."))

    if not tags.get("rua"):
        findings.append(Finding("low", "DMARC_REPORTING_MISSING", "Aggregate reporting address (rua) is not configured."))

    if tags.get("aspf") not in (None, "r", "s"):
        findings.append(Finding("medium", "DMARC_ASPF_INVALID", "SPF alignment mode is invalid."))
    if tags.get("adkim") not in (None, "r", "s"):
        findings.append(Finding("medium", "DMARC_ADKIM_INVALID", "DKIM alignment mode is invalid."))

    problems = [finding for finding in findings if finding.severity != "info"]
    status = "warning" if problems else "pass"
    return CheckResult(status=status, record=record, findings=findings)
