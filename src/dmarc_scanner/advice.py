"""Fixed remediation advice. The agent quotes this instead of inventing fixes."""

ADVICE = {
    "SPF_MISSING": "List every service that sends mail for the domain, then publish one SPF record ending in ~all or -all.",
    "SPF_MULTIPLE": "Merge the SPF records into one. Several records make SPF fail with a permanent error.",
    "SPF_ALL_MISSING": "End the SPF record with ~all or -all so unlisted senders are not treated as neutral.",
    "SPF_ALL_PERMISSIVE": "Replace +all. It authorises every server on the internet to send as this domain.",
    "SPF_ALL_NEUTRAL": "Replace ?all with ~all, then -all once all legitimate senders are listed.",
    "SPF_DNS_LOOKUP_LIMIT": "Remove unused include mechanisms. SPF fails when more than 10 DNS lookups are needed.",
    "SPF_INCLUDE_INVALID": "Remove the reference, or ask the service it belongs to for the right name.",
    "SPF_INCLUDE_UNKNOWN": "Run the scan again. The status of this reference is unknown.",
    "SPF_MACRO": "Check this reference by hand. It depends on each message, so a scan cannot follow it.",
    "SPF_SYNTAX": "Correct the invalid part. Receivers can reject the whole SPF record because of it.",
    "SPF_VOID_LOOKUPS": "Remove names that no longer exist from the SPF record.",
    "SPF_MX_LIMIT": "Replace mx with the addresses of the servers that send mail.",
    "DMARC_MISSING": "Start with p=none and a rua address, so you collect reports before anything is blocked.",
    "DMARC_MULTIPLE": "Keep one DMARC record. Receivers ignore DMARC when there are several.",
    "DMARC_POLICY_NONE": "Review the aggregate reports, fix legitimate senders that fail, then move to p=quarantine.",
    "DMARC_POLICY_QUARANTINE": "Move to p=reject once reports show that legitimate mail passes.",
    "DMARC_POLICY_INVALID": "Set p to none, quarantine or reject.",
    "DMARC_PCT_INVALID": "Remove pct. The current standard no longer uses it.",
    "DMARC_PCT_PARTIAL": "Remove pct once reports look clean. The current standard no longer uses it.",
    "DMARC_REPORTING_MISSING": "Add rua=mailto:... so you can see who sends mail as the domain.",
    "DMARC_REPORTING_INVALID": "Write the reporting address as mailto:name@example.com.",
    "DMARC_INHERITED": "No change is needed. Publish a separate record only if this subdomain needs its own policy.",
    "DMARC_TEST_MODE": "Remove t=y when reports show that legitimate mail passes.",
    "DMARC_ASPF_INVALID": "Set aspf to r or s, or remove it.",
    "DMARC_ADKIM_INVALID": "Set adkim to r or s, or remove it.",
    "DKIM_SELECTORS_NOT_PROVIDED": "Ask the mail provider for the DKIM selector. DKIM status is unknown until it is checked.",
    "DKIM_SELECTOR_INVALID": "Check the spelling of the selector.",
    "DKIM_SELECTOR_MISSING": "Publish the DKIM key for this selector, or check that the selector is still in use.",
    "DKIM_KEY_REVOKED": "The key is empty. Publish a new key if the selector should still sign mail.",
    "DKIM_KEY_WEAK": "Replace the key with a 2048-bit RSA key.",
    "DKIM_KEY_INVALID": "Publish the public key again. The current value cannot be read.",
    "DKIM_KEY_UNKNOWN": "Check the key type with the mail provider.",
}

STAGES = ("none", "quarantine", "reject")


def propose_dmarc(stage: str, report_email: str) -> str:
    """Build a DMARC record for a human to review. Nothing is published."""
    if stage not in STAGES:
        raise ValueError("stage must be none, quarantine or reject.")
    local, at, host = report_email.partition("@")
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_+")
    if not (local and at and "." in host) or not set(local + host) <= allowed:
        raise ValueError("report_email must be a plain email address.")
    return f"v=DMARC1; p={stage}; rua=mailto:{report_email}"
