"""DKIM key record checks based on RFC 6376, RFC 8301 and RFC 8463."""
import base64
import binascii
import re

from .dns import DnsLookupError, resolve_txt
from .models import CheckResult, Finding

_LABEL = r"[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?"
SELECTOR = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$", re.IGNORECASE)
UNKNOWN = ("DKIM_UNKNOWN", "DKIM_SELECTOR_INVALID")
INVALID = ("DKIM_RECORD_INVALID", "DKIM_KEY_INVALID", "DKIM_MULTIPLE")


def tag_pairs(record: str) -> list[tuple[str, str]]:
    items = (item.partition("=") for item in "".join(record.split()).split(";"))
    return [(key, value) for key, equals, value in items if equals]


def parse_tags(record: str) -> dict[str, str]:
    return dict(tag_pairs(record))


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


def record_problem(record: str) -> str | None:
    """Return why receivers ignore the record, or None when they can use it."""
    keys = [key for key, _ in tag_pairs(record)]
    tags = parse_tags(record)
    if len(keys) != len(set(keys)):
        return "a tag is repeated"
    if "v" in tags and (keys[0] != "v" or tags["v"] != "DKIM1"):
        return "v must come first and be DKIM1"
    if "p" not in tags:
        return "the public key (p) is missing"
    if not {"*", "email"} & set(tags.get("s", "*").split(":")):
        return "the key is not for email (s)"
    return None


def check_key(record: str, selector: str) -> Finding | None:
    problem = record_problem(record)
    if problem:
        return Finding("medium", "DKIM_RECORD_INVALID", f"The DKIM record for selector {selector} is ignored: {problem}.")
    tags = parse_tags(record)
    if not tags["p"]:
        return Finding("medium", "DKIM_KEY_REVOKED", f"DKIM key is empty or revoked for selector {selector}.")
    if "sha256" not in tags.get("h", "sha256").lower().split(":"):
        return Finding("medium", "DKIM_KEY_INVALID", f"The DKIM key for selector {selector} does not allow SHA-256, which is required.")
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
            findings.append(Finding("info", "DKIM_SELECTOR_INVALID", f"DKIM selector is invalid: {selector}. Its status is unknown."))
            continue
        try:
            found = resolve_txt(f"{selector}._domainkey.{domain}", resolver)
        except DnsLookupError as exc:
            findings.append(Finding("info", "DKIM_UNKNOWN", f"{exc}. The status is unknown."))
            continue
        records += found
        if not found:
            findings.append(Finding("medium", "DKIM_SELECTOR_MISSING", f"No DKIM record found for selector {selector}."))
        elif len(found) > 1:
            findings.append(Finding("medium", "DKIM_MULTIPLE", f"Selector {selector} has several records, so the result is undefined."))
        else:
            finding = check_key(found[0], selector)
            if finding:
                findings.append(finding)

    codes = {finding.code for finding in findings}
    problems = [finding for finding in findings if finding.severity != "info"]
    if codes & set(UNKNOWN):
        status, state = "not_checked", "unknown"
    elif not records:
        status, state = "fail", "missing"
    else:
        status = "warning" if problems else "pass"
        state = "invalid" if codes & set(INVALID) else "found"
    return CheckResult(status, " | ".join(records) or None, findings, state, lookup_failed="DKIM_UNKNOWN" in codes)
