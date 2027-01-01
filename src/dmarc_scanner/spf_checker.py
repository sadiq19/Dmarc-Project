"""SPF checks based on RFC 7208."""
import ipaddress
import re

from .dns import DnsLookupError, count_records, mail_hosts, resolve_txt
from .models import CheckResult, Finding, unknown

MAX_LOOKUPS = 10
MAX_VOID_LOOKUPS = 2
MAX_MX_HOSTS = 10
UNKNOWN = "unknown"  # Reading stopped, so the record's fallback cannot be known.

# The grammar in RFC 7208 section 12.
MODIFIER = re.compile(r"[a-z][a-z0-9_.-]*=", re.IGNORECASE)
IP4_PREFIX = r"/(?:[12]?[0-9]|3[0-2])"
IP6_PREFIX = r"/(?:[1-9]?[0-9]|1[01][0-9]|12[0-8])"
CIDR = rf"(?:{IP4_PREFIX})?(?:/{IP6_PREFIX})?"
MACRO = r"(?:%\{[slodiphcrtv][0-9]*r?[.\-+,/_=]*\}|%%|%_|%-)"
MACRO_STRING = rf"(?:{MACRO}|[\x21-\x24\x26-\x7e])*"
# Needs a letter or an inner hyphen, so an IP address is not a name.
TOP_LABEL = r"(?=[0-9]*[a-z]|[a-z0-9]+-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = rf"{MACRO_STRING}(?:\.{TOP_LABEL}\.?|{MACRO})"
TERM = re.compile(
    rf"[+\-?~]?(?:all|include:{DOMAIN}|exists:{DOMAIN}|ptr(?::{DOMAIN})?|(?:a|mx)(?::{DOMAIN})?{CIDR}"
    rf"|ip4:[0-9.]+(?:{IP4_PREFIX})?|ip6:[0-9a-f:.]+(?:{IP6_PREFIX})?)"
    rf"|(?:redirect|exp)={DOMAIN}|(?!(?:redirect|exp)=)[a-z][a-z0-9_.-]*={MACRO_STRING}",
    re.IGNORECASE | re.ASCII,
)
ATTEMPT = re.compile(r"\bv\W*spf1(?!\d)", re.IGNORECASE)

# RFC 7208 makes each of these a permanent error: SPF gives no protection.
PERMANENT_ERRORS = {
    "SPF_SYNTAX", "SPF_INCLUDE_INVALID", "SPF_DNS_LOOKUP_LIMIT", "SPF_VOID_LOOKUPS", "SPF_MX_LIMIT",
}


def split_term(term: str) -> tuple[str, str, str]:
    """Split a mechanism into qualifier, name and target."""
    qualifier, rest = (term[0], term[1:]) if term[0] in "+-~?" else ("+", term)
    name = re.split("[:/]", rest, maxsplit=1)[0].lower()
    return qualifier, name, rest[len(name):].removeprefix(":")


def strip_cidr(target: str) -> str:
    """Remove the prefix lengths from "host/24//64"."""
    return re.sub(rf"{CIDR}$", "", target, count=1)


def covers_everyone(networks: list) -> bool:
    """Say if the networks together hold every IPv4 or every IPv6 address."""
    return any(
        network.prefixlen == 0
        for version in (4, 6)
        for network in ipaddress.collapse_addresses(net for net in networks if net.version == version)
    )


def is_valid(term: str) -> bool:
    if not TERM.fullmatch(term):
        return False
    if MODIFIER.match(term):
        return True
    _, name, target = split_term(term)
    if name in ("ip4", "ip6"):
        try:
            return ipaddress.ip_network(target, strict=False).version == int(name[2])
        except ValueError:
            return False
    return True


def syntax_problem(terms: list[str]) -> str | None:
    """Return the first part that breaks the grammar, or None."""
    for term in terms:
        if not is_valid(term):
            return term
    for name in ("redirect=", "exp="):
        repeated = [term for term in terms if term.lower().startswith(name)]
        if len(repeated) > 1:
            return repeated[1]
    return None


class _Walk:
    """Reads a record and everything it refers to, like a receiving mail server.

    It assumes that no mechanism matches, which gives the highest lookup count.
    """

    def __init__(self, resolver):
        self.resolver = resolver
        self.lookups = 0
        self.void_lookups = 0
        self.lookup_failed = False
        self.findings: dict[str, Finding] = {}

    def add(self, severity, code, message):
        self.findings.setdefault(code, Finding(severity, code, message))

    def fail(self, error: DnsLookupError):
        self.lookup_failed = True
        self.add("info", "SPF_INCLUDE_UNKNOWN", f"{error}. The SPF result is unknown.")

    def follow(self, target: str) -> str | None:
        """Read the SPF record at target and return its fallback, like read()."""
        if self.lookups > MAX_LOOKUPS:
            return UNKNOWN
        if "%" in target:
            self.add("info", "SPF_MACRO", f"{target} depends on each message, so it was not followed.")
            return UNKNOWN
        try:
            records = spf_records(target, self.resolver)
        except DnsLookupError as exc:
            self.fail(exc)
            return UNKNOWN
        if len(records) != 1:
            self.add("high", "SPF_INCLUDE_INVALID", f"SPF refers to {target}, which does not have exactly one SPF record.")
            return UNKNOWN
        return self.read(records[0], target)

    def count_hosts(self, name: str, host: str) -> int:
        """Count what a, mx or exists points to, and note empty answers and too many mail servers."""
        if self.lookups > MAX_LOOKUPS or "%" in host:
            return 0
        try:
            hosts = count_records(host, "MX" if name == "mx" else "A", self.resolver)
            if name == "a" and not hosts:
                hosts = count_records(host, "AAAA", self.resolver)
        except DnsLookupError as exc:
            self.fail(exc)
            return 0
        if not hosts:
            self.void_lookups += 1
        if name == "mx" and hosts > MAX_MX_HOSTS:
            self.add("high", "SPF_MX_LIMIT", f"{host} has more than {MAX_MX_HOSTS} mail servers, which makes SPF fail.")
        return hosts

    def opens_to_everyone(self, name: str, target: str, host: str) -> bool:
        """Say if a or mx has a prefix length of 0 next to a real address, like "a/0"."""
        ip4_length, _, ip6_length = target[len(strip_cidr(target)):].partition("//")
        types = [kind for kind, length in (("A", ip4_length.strip("/")), ("AAAA", ip6_length)) if length == "0"]
        if not types or "%" in host or self.lookups > MAX_LOOKUPS:
            return False
        try:
            hosts = mail_hosts(host, self.resolver)[:MAX_MX_HOSTS] if name == "mx" else [host]
            return any(count_records(item, kind, self.resolver) for item in hosts for kind in types)
        except DnsLookupError as exc:
            self.fail(exc)
            return False

    def read(self, record: str, domain: str) -> str | None:
        """Return the qualifier for senders that nothing else matches.

        None means that the record has no all mechanism.
        """
        terms = [term for term in record.split(" ")[1:] if term]
        problem = syntax_problem(terms)
        if problem:
            self.add("high", "SPF_SYNTAX", f"The SPF record at {domain} has an invalid part: {problem}")
            return UNKNOWN

        redirect = None
        approved = []  # The networks that pass.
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

            matches_everyone = False
            if name == "include":
                matches_everyone = self.follow(target) == "+"
            elif name in ("a", "mx"):
                host = strip_cidr(target) or domain
                self.count_hosts(name, host)
                matches_everyone = self.opens_to_everyone(name, target, host)
            elif name == "exists":
                matches_everyone = self.count_hosts(name, target) > 0
            elif name in ("ip4", "ip6"):
                network = ipaddress.ip_network(target, strict=False)
                approved += [network] if qualifier == "+" else []
                matches_everyone = network.prefixlen == 0 or covers_everyone(approved)
            if matches_everyone:
                return qualifier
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
    try:
        records = spf_records(domain, resolver)
        attempts = [] if records else [text for text in resolve_txt(domain, resolver) if ATTEMPT.search(text)]
    except DnsLookupError as exc:
        return unknown("SPF_UNKNOWN", exc)
    if attempts:
        return CheckResult(
            "fail", " | ".join(attempts), state="invalid",
            findings=[Finding("high", "SPF_RECORD_INVALID", "The record is ignored because it does not start with v=spf1 followed by a space.")],
        )
    if not records:
        return CheckResult("fail", findings=[Finding("high", "SPF_MISSING", "No SPF record was found.")])
    if len(records) > 1:
        return CheckResult(
            "fail", " | ".join(records), state="invalid",
            findings=[Finding("high", "SPF_MULTIPLE", "Multiple SPF records were found.")],
        )

    record = records[0]
    walk = _Walk(resolver)
    fallback = walk.read(record, domain)

    if walk.lookups > MAX_LOOKUPS:
        walk.add("high", "SPF_DNS_LOOKUP_LIMIT", "SPF needs more than 10 DNS lookups, so SPF can fail for legitimate mail.")
    if walk.void_lookups > MAX_VOID_LOOKUPS:
        walk.add("high", "SPF_VOID_LOOKUPS", "SPF refers to more than 2 names without an address, so SPF can fail for legitimate mail.")
    if fallback == "+":
        walk.add("high", "SPF_ALL_PERMISSIVE", "SPF explicitly allows all senders.")
    elif fallback == "?":
        walk.add("medium", "SPF_ALL_NEUTRAL", "SPF uses a neutral fallback policy.")
    elif fallback is None:
        walk.add("high", "SPF_ALL_MISSING", "SPF record has no all mechanism.")

    findings = list(walk.findings.values())
    if walk.lookup_failed:
        return CheckResult("not_checked", record, findings, lookup_failed=True)
    if PERMANENT_ERRORS & set(walk.findings):
        return CheckResult("fail", record, findings, state="invalid")
    problems = [finding for finding in findings if finding.severity != "info"]
    return CheckResult("warning" if problems else "pass", record, findings)
