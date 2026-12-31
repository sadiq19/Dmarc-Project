from .dns import resolve_txt
from .models import CheckResult, Finding
import base64
import binascii
import re


_LABEL = r"[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?"
SELECTOR = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$", re.IGNORECASE)


def analyze(domain: str, selectors: list[str] | None = None, resolver=None) -> CheckResult:
    if not selectors:
        return CheckResult(
            status="not_checked",
            findings=[Finding("info", "DKIM_SELECTORS_NOT_PROVIDED", "No DKIM selectors were provided.")],
        )

    records = []
    findings = []
    for selector in selectors:
        if not SELECTOR.fullmatch(selector):
            findings.append(Finding("medium", "DKIM_SELECTOR_INVALID", f"DKIM selector is invalid: {selector}."))
            continue
        name = f"{selector}._domainkey.{domain}"
        answers = resolve_txt(name, resolver)
        dkim = [answer for answer in answers if answer.lower().startswith("v=dkim1") or "p=" in answer.lower()]
        if not dkim:
            findings.append(Finding("high", "DKIM_SELECTOR_MISSING", f"No DKIM record found for selector {selector}."))
        else:
            record = dkim[0]
            records.append(record)
            tags = {}
            for item in record.replace(" ", "").split(";"):
                if "=" in item:
                    key, value = item.split("=", 1)
                    tags[key.lower()] = value
            key = tags.get("p", "")
            if not key:
                findings.append(Finding("high", "DKIM_KEY_REVOKED", f"DKIM key is empty or revoked for selector {selector}."))
            else:
                try:
                    decoded = base64.b64decode(key, validate=True)
                    if tags.get("k", "rsa").lower() == "ed25519":
                        if len(decoded) != 32:
                            findings.append(Finding("medium", "DKIM_KEY_INVALID", f"DKIM public key is invalid for selector {selector}."))
                    elif len(decoded) < 256:
                        findings.append(Finding("medium", "DKIM_KEY_WEAK", f"DKIM key is smaller than 2048 bits for selector {selector}."))
                except (ValueError, binascii.Error):
                    findings.append(Finding("medium", "DKIM_KEY_INVALID", f"DKIM public key is invalid for selector {selector}."))

    status = "pass" if records and not findings else ("warning" if records else "fail")
    return CheckResult(status=status, record=" | ".join(records) if records else None, findings=findings)
