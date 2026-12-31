import dns.exception
import dns.resolver


class DnsLookupError(OSError):
    """The DNS query failed, so nothing is known about the record."""


def resolve_txt(name: str, resolver: dns.resolver.Resolver | None = None) -> list[str]:
    active_resolver = resolver or dns.resolver.Resolver(configure=True)
    try:
        answers = active_resolver.resolve(name, "TXT", lifetime=active_resolver.timeout)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as exc:
        raise DnsLookupError(f"DNS lookup failed for {name}: {type(exc).__name__}") from exc
    records = []
    for answer in answers:
        parts = getattr(answer, "strings", None)
        if not parts:
            continue
        text_parts = [
            part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
            for part in parts
        ]
        records.append("".join(text_parts))
    return sorted(set(records))
