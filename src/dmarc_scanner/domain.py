import re
from urllib.parse import urlsplit

LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def normalize_domain(domain: str) -> str:
    """Return the domain in a domain name, web address or email address."""
    domain = domain.strip()
    if not domain:
        raise ValueError("Domain cannot be empty.")
    domain = urlsplit(domain if "://" in domain else f"//{domain}").hostname or ""
    domain = domain.rstrip(".")
    if len(domain) > 253:
        raise ValueError("Domain name exceeds 253 characters.")

    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Domain contains invalid IDNA characters.") from exc

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise ValueError("Enter a fully qualified domain name.")
    if any(not LABEL.fullmatch(label) for label in labels):
        raise ValueError("Domain contains invalid characters or labels.")
    if labels[-1].isdigit():
        raise ValueError("Enter a domain name, not an IP address.")
    return ascii_domain
