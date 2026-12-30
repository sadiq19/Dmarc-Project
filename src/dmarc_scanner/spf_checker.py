from .dns import resolve_txt
from .models import CheckResult, Finding


def analyze(domain: str, resolver=None) -> CheckResult:
    records = resolve_txt(domain, resolver)
    spf_records = [record for record in records if record.lower().startswith("v=spf1")]

    if not spf_records:
        return CheckResult(
            status="fail",
            findings=[Finding("high", "SPF_MISSING", "No SPF record was found.")],
        )
    if len(spf_records) > 1:
        return CheckResult(
            status="fail",
            record=spf_records[0],
            findings=[Finding("high", "SPF_MULTIPLE", "Multiple SPF records were found.")],
        )

    record = spf_records[0]
    tokens = record.split()
    findings = []

    all_tokens = [token for token in tokens if token.lower().endswith("all")]
    if not all_tokens:
        findings.append(Finding("high", "SPF_ALL_MISSING", "SPF record has no all mechanism."))
    elif all_tokens[-1].lower() in ("+all", "all"):
        findings.append(Finding("high", "SPF_ALL_PERMISSIVE", "SPF explicitly allows all senders."))
    elif all_tokens[-1].lower() == "?all":
        findings.append(Finding("medium", "SPF_ALL_NEUTRAL", "SPF uses a neutral fallback policy."))

    lookup_terms = ("include:", "a:", "a=", "mx:", "mx=", "ptr:", "exists:", "redirect=")
    lookup_count = sum(
        1 for token in tokens
        if token.lower().startswith(lookup_terms)
    )
    if lookup_count >= 10:
        findings.append(Finding("high", "SPF_DNS_LOOKUP_LIMIT", "SPF may exceed the 10-DNS-lookup limit."))

    status = "pass" if not findings else "warning"
    return CheckResult(status=status, record=record, findings=findings)
