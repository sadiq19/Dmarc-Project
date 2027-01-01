import dns.resolver

from .dkim_checker import analyze as analyze_dkim
from .dmarc_checker import analyze as analyze_dmarc
from .dns import domain_exists
from .domain import normalize_domain
from .scoring import rate
from .spf_checker import analyze as analyze_spf


def scan_domain(domain: str, resolver: str = "8.8.8.8", timeout: float = 5.0,
                dkim_selectors: list[str] | None = None) -> dict:
    normalized = normalize_domain(domain)
    dns_resolver = dns.resolver.Resolver(configure=True)
    dns_resolver.nameservers = [resolver]
    dns_resolver.timeout = timeout
    dns_resolver.lifetime = timeout

    if not domain_exists(normalized, dns_resolver):
        raise ValueError("The domain does not exist in DNS. Check the spelling.")

    spf = analyze_spf(normalized, dns_resolver)
    dkim = analyze_dkim(normalized, dkim_selectors, dns_resolver)
    dmarc = analyze_dmarc(normalized, dns_resolver)

    checks = {"spf": spf, "dkim": dkim, "dmarc": dmarc}
    score, risk = rate(checks)
    assessment_complete = all(check.status != "not_checked" for check in checks.values())

    return {
        "domain": normalized,
        "resolver": resolver,
        "risk_score": score,
        "risk_level": risk,
        "assessment_complete": assessment_complete,
        "checks": {name: check.to_dict() for name, check in checks.items()},
    }
