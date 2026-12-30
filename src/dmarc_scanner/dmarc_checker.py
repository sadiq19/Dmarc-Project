from .dns import resolve_txt
from .models import CheckResult, Finding


def analyze(domain: str, resolver=None) -> CheckResult:
    records = resolve_txt(f"_dmarc.{domain}", resolver)
    dmarc_records = [record for record in records if record.lower().startswith("v=dmarc1")]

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
    if policy == "none":
        findings.append(Finding("high", "DMARC_POLICY_NONE", "DMARC does not enforce message rejection or quarantine."))
    elif policy == "quarantine":
        findings.append(Finding("medium", "DMARC_POLICY_QUARANTINE", "DMARC quarantine policy is configured."))
    elif policy != "reject":
        findings.append(Finding("high", "DMARC_POLICY_INVALID", "DMARC policy is missing or invalid."))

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

    status = "pass" if policy == "reject" and pct == "100" and not findings else "warning"
    return CheckResult(status=status, record=record, findings=findings)
