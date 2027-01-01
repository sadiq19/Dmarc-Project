from dataclasses import asdict

import dns.resolver

from .dmarc_checker import analyze as analyze_dmarc
from .dkim_checker import analyze as analyze_dkim
from .domain import normalize_domain
from .spf_checker import analyze as analyze_spf


def scan_domain(domain: str, resolver: str = "8.8.8.8", timeout: float = 5.0,
                dkim_selectors: list[str] | None = None) -> dict:
    normalized = normalize_domain(domain)
    dns_resolver = dns.resolver.Resolver(configure=True)
    dns_resolver.nameservers = [resolver]
    dns_resolver.timeout = timeout
    dns_resolver.lifetime = timeout

    spf = analyze_spf(normalized, dns_resolver)
    dkim = analyze_dkim(normalized, dkim_selectors, dns_resolver)
    dmarc = analyze_dmarc(normalized, dns_resolver)

    score = 100
    if spf.status == "fail":
        score -= 30
    elif spf.status == "warning":
        score -= 15

    if dmarc.status == "fail":
        score -= 40
    elif dmarc.status == "warning":
        score -= 20

    if dkim.status == "fail":
        score -= 20
    elif dkim.status == "warning":
        score -= 10

    score = max(score, 0)
    assessment_complete = all(
        check.status != "not_checked" for check in (spf, dkim, dmarc)
    )
    if not assessment_complete:
        risk = "incomplete"
    elif score >= 80:
        risk = "low"
    elif score >= 50:
        risk = "medium"
    else:
        risk = "high"

    return {
        "domain": normalized,
        "resolver": resolver,
        "risk_score": score,
        "risk_level": risk,
        "assessment_complete": assessment_complete,
        "checks": {
            "spf": spf.to_dict(),
            "dkim": dkim.to_dict(),
            "dmarc": dmarc.to_dict(),
        },
    }
