"""SPF checks based on RFC 7208."""
import ipaddress
import re

from .dns import DnsLookupError, count_records, resolve_txt
from .models import CheckResult, Finding

MAX_LOOKUPS = 10
MAX_VOID_LOOKUPS = 2
MAX_MX_HOSTS = 10
MODIFIER = re.compile(r"^[a-z][a-z0-9_.-]*=", re.IGNORECASE)
CIDR = re.compile(r"^(?:/(\d{1,2}))?(?://(\d{1,3}))?$")


def split_term(term: str) -> tuple[str, str, str]:
    """Split a mechanism into qualifier, name and target."""
    qualifier, rest = (term[0], term[1:]) if term[0] in "+-~?" else ("+", term)
    name = re.split("[:/]", rest, maxsplit=1)[0].lower()
    return qualifier, name, rest[len(name):].removeprefix(":")


def split_cidr(target: str) -> tuple[str, bool]:
    """Split "host/24//64" into the host and whether the prefix lengths are valid."""
    host, slash, rest = target.partition("/")
    match = CIDR.fullmatch(slash + rest)
    valid = bool(match) and int(match[1] or 0) <= 32 and int(match[2] or 0) <= 128
    return host, valid


def is_valid(term: str) -> bool:
    if MODIFIER.match(term):
        name, _, value = term.partition("=")
        return bool(value) or name.lower() not in ("redirect", "exp")
    _, name, target = split_term(term)
    if name == "all":
        return not target and ":" not in term
    if name in ("include", "exists"):
        return bool(target) and "/" not in target.partition("%{")[0]
    if name in ("a", "mx"):
        return split_cidr(target)[1] and not term.endswith(":")
    if name == "ptr":
        return "/" not in target
    if name in ("ip4", "ip6"):
        try:
            return ipaddress.ip_network(target, strict=False).version == int(name[2])
        except ValueError:
            return False
    return False


class _Walk:
    """Reads a record and everything it refers to, like a receiving mail server.

    It assumes that no mechanism matches, which gives the highest lookup count.
    """

    def __init__(self, resolver):
        self.resolver = resolver
        self.lookups = 0
        self.void_lookups = 0
        self.findings: dict[str, Finding] = {}

    def add(self, severity, code, message):
        self.findings.setdefault(code, Finding(severity, code, message))

    def follow(self, target: str) -> str | None:
        """Read the SPF record at target. Return its all qualifier, if any."""
        if self.lookups > MAX_LOOKUPS:
            return None
        if "%" in target:
            self.add("info", "SPF_MACRO", f"{target} depends on each message, so it was not followed.")
            return None
        try:
            records = spf_records(target, self.resolver)
        except DnsLookupError:
            self.add("low", "SPF_INCLUDE_UNKNOWN", f"The SPF record at {target} could not be looked up.")
            return None
        if len(records) != 1:
            self.add("high", "SPF_INCLUDE_INVALID", f"SPF refers to {target}, which does not have exactly one SPF record.")
            return None
        return self.read(records[0], target)

    def count_hosts(self, name: str, host: str):
        """Count a or mx targets that do not exist, and mx targets with too many hosts."""
        if self.lookups > MAX_LOOKUPS or "%" in host:
            return
        try:
            if name == "mx":
                hosts = count_records(host, "MX", self.resolver)
            else:
                hosts = count_records(host, "A", self.resolver) or count_records(host, "AAAA", self.resolver)
        except DnsLookupError:
            self.add("low", "SPF_INCLUDE_UNKNOWN", f"The address of {host} could not be looked up.")
            return
        if not hosts:
            self.void_lookups += 1
        if name == "mx" and hosts > MAX_MX_HOSTS:
            self.add("high", "SPF_MX_LIMIT", f"{host} has more than {MAX_MX_HOSTS} mail servers, which makes SPF fail.")

    def read(self, record: str, domain: str) -> str | None:
        terms = record.split()[1:]
        bad = [term for term in terms if not is_valid(term)]
        if bad:
            self.add("high", "SPF_SYNTAX", f"The SPF record at {domain} has an invalid part: {bad[0]}")
            return None

        redirect = None
        for term in terms:
            if MODIFIER.match(term):
                if term.lower().startswith("redirect="):
                    redirect = term.partition("=")[2]
                continue
            qualifier, name, target = split_term(term)
            if name == "all":
                return qualifier  # Everything after all is ignored.
            if name in ("include", "a", "mx", "ptr", "exists"):
                self.lookups += 1
            if name == "include" and self.follow(target) == "+" and qualifier == "+":
                return "+"  # The included record approves every sender.
            if name in ("a", "mx"):
                self.count_hosts(name, split_cidr(target)[0] or domain)
            if name in ("ip4", "ip6") and qualifier == "+":
                if ipaddress.ip_network(target, strict=False).prefixlen == 0:
                    return "+"  # The network covers every address.
        if redirect:
            self.lookups += 1
            return self.follow(redirect)
        return None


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
    qualifier = walk.read(record, domain)

    if walk.lookups > MAX_LOOKUPS:
        walk.add("high", "SPF_DNS_LOOKUP_LIMIT", "SPF needs more than 10 DNS lookups, so SPF can fail for legitimate mail.")
    if walk.void_lookups > MAX_VOID_LOOKUPS:
        walk.add("high", "SPF_VOID_LOOKUPS", "SPF refers to more than 2 names without an address, so SPF can fail for legitimate mail.")
    if qualifier == "+":
        walk.add("high", "SPF_ALL_PERMISSIVE", "SPF explicitly allows all senders.")
    elif qualifier == "?":
        walk.add("medium", "SPF_ALL_NEUTRAL", "SPF uses a neutral fallback policy.")
    elif qualifier is None and not walk.findings:
        walk.add("high", "SPF_ALL_MISSING", "SPF record has no all mechanism.")

    findings = list(walk.findings.values())
    problems = [finding for finding in findings if finding.severity != "info"]
    return CheckResult(status="warning" if problems else "pass", record=record, findings=findings)
