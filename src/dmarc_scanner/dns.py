import dns.exception
import dns.resolver


class DnsLookupError(OSError):
    """The DNS query failed, so nothing is known about the record."""


def _lookup(name: str, record_type: str, resolver) -> list | None:
    """Return the answers, an empty list for no such record, or None for no such name."""
    active_resolver = resolver or dns.resolver.Resolver(configure=True)
    try:
        return list(active_resolver.resolve(name, record_type, lifetime=active_resolver.timeout))
    except dns.resolver.NXDOMAIN:
        return None
    except dns.resolver.NoAnswer:
        return []
    except dns.exception.DNSException as exc:
        raise DnsLookupError(f"DNS lookup failed for {name}: {type(exc).__name__}") from exc


def domain_exists(name: str, resolver=None) -> bool:
    return _lookup(name, "TXT", resolver) is not None


def count_records(name: str, record_type: str, resolver=None) -> int:
    return len(_lookup(name, record_type, resolver) or [])


def resolve_txt(name: str, resolver: dns.resolver.Resolver | None = None) -> list[str]:
    records = []
    for answer in _lookup(name, "TXT", resolver) or []:
        parts = getattr(answer, "strings", None)
        if not parts:
            continue
        text_parts = [
            part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
            for part in parts
        ]
        records.append("".join(text_parts))
    return sorted(set(records))
