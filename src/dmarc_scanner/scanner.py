import dns.resolver

from .dkim_checker import analyze as analyze_dkim
from .dmarc_checker import analyze as analyze_dmarc
from .dns import DnsLookupError, domain_exists
from .domain import normalize_domain
from .scoring import rate
from .spf_checker import analyze as analyze_spf


class DomainNotFoundError(ValueError):
    """DNS answered that the domain does not exist."""


def make_resolver(address: str, timeout: float) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [address]
    resolver.timeout = timeout
    resolver.lifetime = timeout
    resolver.cache = dns.resolver.Cache()  # One scan sees one answer for each name.
    return resolver


def scan_domain(domain: str, resolver: str = "8.8.8.8", timeout: float = 5.0,
                dkim_selectors: list[str] | None = None) -> dict:
    """Scan one domain. Raises ValueError or DnsLookupError when there is no result."""
    normalized = normalize_domain(domain)
    dns_resolver = make_resolver(resolver, timeout)

    if not domain_exists(normalized, dns_resolver):
        raise DomainNotFoundError("The domain does not exist in DNS. Check the spelling.")

    spf = analyze_spf(normalized, dns_resolver)
    dkim = analyze_dkim(normalized, dkim_selectors, dns_resolver)
    dmarc = analyze_dmarc(normalized, dns_resolver)

    checks = {"spf": spf, "dkim": dkim, "dmarc": dmarc}
    score, risk = rate(checks)

    return {
        "domain": normalized,
        "input": domain,
        "state": "ok",
        "reason": None,
        "resolver": resolver,
        "risk_score": score,
        "risk_level": risk,
        "assessment_complete": all(check.status != "not_checked" for check in checks.values()),
        "checks": {name: check.to_dict() for name, check in checks.items()},
    }


def scan(domain: str, resolver: str = "8.8.8.8", timeout: float = 5.0,
         dkim_selectors: list[str] | None = None) -> dict:
    """Scan one domain and always return a result, with a reason when there is no answer."""
    make_resolver(resolver, timeout)  # A wrong resolver address is not the domain's fault.
    domain = domain.encode("utf-8", "replace").decode()
    name = domain
    try:
        name = normalize_domain(domain)
        return scan_domain(domain, resolver, timeout, dkim_selectors)
    except DomainNotFoundError as exc:
        state, reason = "domain_not_found", str(exc)
    except ValueError as exc:
        state, reason = "invalid_input", str(exc)
    except DnsLookupError as exc:
        state, reason = "unknown", f"{exc}. The status is unknown."
    return {
        "domain": name,
        "input": domain,
        "state": state,
        "reason": reason,
        "resolver": resolver,
        "risk_score": None,
        "risk_level": "unknown",
        "assessment_complete": False,
        "checks": {},
    }
