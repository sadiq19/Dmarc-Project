import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver

MALFORMED = (dns.name.EmptyLabel, dns.name.LabelTooLong, dns.name.NameTooLong, dns.name.BadEscape)


class DnsLookupError(OSError):
    """The DNS query failed, so nothing is known about the record."""


def _reason(exc: Exception) -> str:
    if isinstance(exc, dns.exception.Timeout):
        return "timeout"
    answers = {str(error[3]) for error in exc.kwargs.get("errors") or []}
    return ", ".join(sorted(answers)) or type(exc).__name__


def _is_alias(exc: dns.resolver.NXDOMAIN) -> bool:
    """The name is a CNAME. Then NXDOMAIN is about its target, not about the name."""
    return any(
        rrset.name == name and rrset.rdtype == dns.rdatatype.CNAME
        for name, response in (exc.kwargs.get("responses") or {}).items()
        for rrset in response.answer
    )


def _lookup(name: str, record_type: str, resolver) -> list | None:
    """Return the answers, an empty list for no such record, or None for no such name."""
    active_resolver = resolver or dns.resolver.Resolver(configure=True)
    for last_try in (False, True):
        try:
            return list(active_resolver.resolve(name, record_type, lifetime=active_resolver.timeout))
        except dns.resolver.NXDOMAIN as exc:
            return [] if _is_alias(exc) else None
        except dns.resolver.NoAnswer:
            return []
        except MALFORMED:
            return None  # No such name can exist.
        except dns.exception.DNSException as exc:
            if last_try:
                raise DnsLookupError(f"DNS lookup failed for {name}: {_reason(exc)}") from exc


def domain_exists(name: str, resolver=None) -> bool:
    return _lookup(name, "TXT", resolver) is not None


def count_records(name: str, record_type: str, resolver=None) -> int:
    return len(_lookup(name, record_type, resolver) or [])


def mail_hosts(name: str, resolver=None) -> list[str]:
    return [str(record.exchange) for record in _lookup(name, "MX", resolver) or []]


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
