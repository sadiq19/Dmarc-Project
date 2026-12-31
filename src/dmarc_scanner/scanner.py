import dns.resolver

from .dmarc_checker import analyze as analyze_dmarc
from .dkim_checker import analyze as analyze_dkim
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

    spf = analyze_spf(normalized, dns_resolver)
    dkim = analyze_dkim(normalized, dkim_selectors, dns_resolver)
    dmarc = analyze_dmarc(normalized, dns_resolver)

    checks = {"spf": spf, "dkim": dkim, "dmarc": dmarc}
    score, risk = rate(checks)

    return {
        "domain": normalized,
        "resolver": resolver,
        "risk_score": score,
        "risk_level": risk,
        "checks": {name: check.to_dict() for name, check in checks.items()},
    }
