from .dns import DnsLookupError, resolve_txt
from .models import CheckResult, Finding

MAX_LOOKUPS = 10
LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists")


class _Walk:
    """Follows include and redirect the way a receiving mail server does."""

    def __init__(self, resolver):
        self.resolver = resolver
        self.lookups = 0
        self.findings: dict[str, Finding] = {}

    def add(self, severity, code, message):
        self.findings.setdefault(code, Finding(severity, code, message))

    def follow(self, target: str) -> str | None:
        """Read the SPF record at target. Return its all qualifier, if any."""
        if self.lookups > MAX_LOOKUPS or "%{" in target:
            return None
        try:
            records = spf_records(target, self.resolver)
        except DnsLookupError:
            self.add("low", "SPF_INCLUDE_UNKNOWN", f"The SPF record at {target} could not be looked up.")
            return None
        if len(records) != 1:
            self.add("high", "SPF_INCLUDE_INVALID", f"SPF refers to {target}, which does not have exactly one SPF record.")
            return None
        return self.read(records[0])

    def read(self, record: str) -> str | None:
        all_qualifier = None
        redirect = None
        for term in record.lower().split()[1:]:
            if term.startswith("redirect="):
                redirect = term.partition("=")[2]
                continue
            qualifier, mechanism = (term[0], term[1:]) if term[0] in "+-~?" else ("+", term)
            name, _, target = mechanism.partition(":")
            name = name.partition("/")[0]
            if name == "all":
                all_qualifier = qualifier
                break  # Everything after all is ignored.
            if name in LOOKUP_MECHANISMS:
                self.lookups += 1
                if name == "include" and self.follow(target) == "+" and qualifier == "+":
                    all_qualifier = "+"  # The included record approves every sender.
                    break
        if all_qualifier is None and redirect:
            self.lookups += 1
            return self.follow(redirect)
        return all_qualifier


def spf_records(domain: str, resolver=None) -> list[str]:
    return [
        record for record in resolve_txt(domain, resolver)
        if record.lower() == "v=spf1" or record.lower().startswith("v=spf1 ")
    ]


def analyze(domain: str, resolver=None) -> CheckResult:
    records = spf_records(domain, resolver)
    if not records:
        return CheckResult(
            status="fail",
            findings=[Finding("high", "SPF_MISSING", "No SPF record was found.")],
        )
    if len(records) > 1:
        return CheckResult(
            status="fail",
            record=records[0],
            findings=[Finding("high", "SPF_MULTIPLE", "Multiple SPF records were found.")],
        )

    record = records[0]
    walk = _Walk(resolver)
    qualifier = walk.read(record)

    if walk.lookups > MAX_LOOKUPS:
        walk.add("high", "SPF_DNS_LOOKUP_LIMIT", "SPF needs more than 10 DNS lookups, so SPF can fail for legitimate mail.")
    elif qualifier == "+":
        walk.add("high", "SPF_ALL_PERMISSIVE", "SPF explicitly allows all senders.")
    elif qualifier == "?":
        walk.add("medium", "SPF_ALL_NEUTRAL", "SPF uses a neutral fallback policy.")
    elif qualifier is None and not walk.findings:
        walk.add("high", "SPF_ALL_MISSING", "SPF record has no all mechanism.")

    findings = list(walk.findings.values())
    return CheckResult(status="warning" if findings else "pass", record=record, findings=findings)
