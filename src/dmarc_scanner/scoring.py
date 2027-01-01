"""Turns check results into one score and one risk level."""
from .models import CheckResult

FAIL = {"spf": 30, "dkim": 20, "dmarc": 40}
WARNING = {"spf": 15, "dkim": 10, "dmarc": 20}


def rate(checks: dict[str, CheckResult]) -> tuple[int | None, str]:
    """Return a score (100 is best) and a risk level that never disagree.

    Risk is high when forged mail gets through: DMARC does not block it, or SPF
    approves every sender. Other serious findings give medium risk, because an
    enforced DMARC policy still stops forged mail.

    A failed DNS lookup gives no score. The risk is then unknown, unless the
    answers that did arrive already prove that it is high.
    """
    score = 100
    severities = set()
    spoofable = False
    for name, check in checks.items():
        if check.status == "fail":
            score -= FAIL[name]
        elif check.status == "warning":
            score -= WARNING[name]
        for finding in check.findings:
            severities.add(finding.severity)
            if finding.severity == "high" and (name == "dmarc" or finding.code == "SPF_ALL_PERMISSIVE"):
                spoofable = True

    if any(check.lookup_failed for check in checks.values()):
        return None, "high" if spoofable else "unknown"
    if spoofable:
        return max(min(score, 49), 0), "high"
    if severities & {"high", "medium"}:
        return max(min(score, 79), 50), "medium"
    return max(score, 80), "low"
