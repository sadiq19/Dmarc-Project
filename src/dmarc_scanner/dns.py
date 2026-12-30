import dns.resolver


def resolve_txt(name: str, resolver: dns.resolver.Resolver | None = None) -> list[str]:
    active_resolver = resolver or dns.resolver.Resolver(configure=True)
    try:
        answers = active_resolver.resolve(name, "TXT", lifetime=active_resolver.timeout)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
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
