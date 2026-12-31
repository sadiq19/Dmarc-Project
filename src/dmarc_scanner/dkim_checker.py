import base64
import binascii
import re

from .dns import resolve_txt
from .models import CheckResult, Finding

_LABEL = r"[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?"
SELECTOR = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$", re.IGNORECASE)


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for item in "".join(record.split()).split(";"):
        key, equals, value = item.partition("=")
        if equals:
            tags[key.lower()] = value
    return tags


def dkim_records(domain: str, selector: str, resolver=None) -> list[str]:
    answers = resolve_txt(f"{selector}._domainkey.{domain}", resolver)
    return [
        answer for answer in answers
        if "p" in parse_tags(answer) and parse_tags(answer).get("v", "DKIM1") == "DKIM1"
    ]


def _der_value(data: bytes, tag: int) -> tuple[bytes, bytes]:
    """Return the content of the first DER element and the bytes after it."""
    if len(data) < 2 or data[0] != tag:
        raise ValueError("Unexpected key format.")
    size, start = data[1], 2
    if size & 0x80:
        start = 2 + (size & 0x7F)
        size = int.from_bytes(data[2:start], "big")
    if len(data) < start + size:
        raise ValueError("The key is cut off.")
    return data[start:start + size], data[start + size:]


def rsa_bits(der: bytes) -> int:
    """Return the RSA key size. Accepts both formats that DKIM keys use."""
    body, _ = _der_value(der, 0x30)
    if body[:1] == b"\x30":  # SubjectPublicKeyInfo wraps the key in a bit string.
        _, rest = _der_value(body, 0x30)
        bits, _ = _der_value(rest, 0x03)
        body, _ = _der_value(bits[1:], 0x30)
    modulus, _ = _der_value(body, 0x02)
    return int.from_bytes(modulus, "big").bit_length()


def check_key(record: str, selector: str) -> Finding | None:
    tags = parse_tags(record)
    if not tags["p"]:
        return Finding("medium", "DKIM_KEY_REVOKED", f"DKIM key is empty or revoked for selector {selector}.")
    kind = tags.get("k", "rsa").lower()
    try:
        key = base64.b64decode(tags["p"], validate=True)
        if kind == "ed25519" and len(key) != 32:
            raise ValueError("Wrong key length.")
        bits = rsa_bits(key) if kind == "rsa" else None
    except (ValueError, binascii.Error):
        return Finding("medium", "DKIM_KEY_INVALID", f"DKIM public key is invalid for selector {selector}.")
    if bits is not None and bits < 2048:
        severity = "medium" if bits < 1024 else "low"
        return Finding(severity, "DKIM_KEY_WEAK", f"DKIM key for selector {selector} has {bits} bits. 2048 is recommended.")
    if kind not in ("rsa", "ed25519"):
        return Finding("info", "DKIM_KEY_UNKNOWN", f"Selector {selector} uses an unknown key type: {kind}.")
    return None


def analyze(domain: str, selectors: list[str] | None = None, resolver=None) -> CheckResult:
    if not selectors:
        return CheckResult(
            status="not_checked",
            findings=[Finding("info", "DKIM_SELECTORS_NOT_PROVIDED", "DKIM status is unknown. DNS cannot list selectors, so give one to check it.")],
        )

    records = []
    findings = []
    for selector in selectors:
        if not SELECTOR.fullmatch(selector):
            findings.append(Finding("medium", "DKIM_SELECTOR_INVALID", f"DKIM selector is invalid: {selector}."))
            continue
        found = dkim_records(domain, selector, resolver)
        if not found:
            findings.append(Finding("medium", "DKIM_SELECTOR_MISSING", f"No DKIM record found for selector {selector}."))
            continue
        records.append(found[0])
        finding = check_key(found[0], selector)
        if finding:
            findings.append(finding)
    if not records:
        return CheckResult(status="fail", findings=findings)
    problems = [finding for finding in findings if finding.severity != "info"]
    return CheckResult(status="warning" if problems else "pass", record=" | ".join(records), findings=findings)
