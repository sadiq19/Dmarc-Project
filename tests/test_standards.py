"""One test for each mistake found when the scanner was compared with the RFCs."""
import json
import time

import dns.message
import dns.name
import dns.resolver
import pytest

from dmarc_scanner import scan_domain
from dmarc_scanner.cli import main
from dmarc_scanner.domain import normalize_domain
from dmarc_scanner.scanner import scan

REJECT = "v=DMARC1; p=reject; rua=mailto:reports@x.no"
TIMEOUT = dns.resolver.LifetimeTimeout(timeout=5, errors=[])


@pytest.fixture
def fake_dns(monkeypatch):
    records = {}

    def resolve(self, name, record_type, lifetime=None):
        dns.name.from_text(name)  # Raises for malformed names, like the real resolver.
        values = records.get(name)
        if isinstance(values, Exception):
            raise values
        if not values:
            raise dns.resolver.NXDOMAIN()
        return [type("Answer", (), {"strings": [value.encode()]})() for value in values]

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)
    return records


def check(fake_dns, spf="v=spf1 -all", dmarc=REJECT, domain="x.no", selectors=None, **extra):
    fake_dns.update({"x.no": [spf], "_dmarc.x.no": [dmarc], **extra})
    return scan_domain(domain, dkim_selectors=selectors)


def codes(result, name):
    return [finding["code"] for finding in result["checks"][name]["findings"]]


# Every domain gets an answer or a reason.

def test_dns_failure_on_dmarc_keeps_the_spf_answer(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 -all"], "_dmarc.x.no": TIMEOUT})
    result = scan_domain("x.no")
    assert result["checks"]["spf"]["state"] == "found"
    assert result["checks"]["dmarc"]["state"] == "unknown"
    assert "timeout" in result["checks"]["dmarc"]["findings"][0]["message"]
    assert (result["risk_score"], result["risk_level"]) == (None, "unknown")


@pytest.mark.parametrize("dmarc, risk", [(REJECT, "unknown"), ("v=DMARC1; p=none", "high")])
def test_failed_include_gives_no_score(fake_dns, dmarc, risk):
    result = check(fake_dns, "v=spf1 include:slow.no -all", dmarc, **{"slow.no": TIMEOUT})
    assert result["checks"]["spf"]["state"] == "unknown"
    assert result["checks"]["spf"]["record"] == "v=spf1 include:slow.no -all"
    assert (result["risk_score"], result["risk_level"]) == (None, risk)


def test_failed_dkim_lookup_is_unknown(fake_dns):
    result = check(fake_dns, selectors=["s1"], **{"s1._domainkey.x.no": TIMEOUT})
    assert result["checks"]["dkim"]["state"] == "unknown"
    assert result["risk_score"] is None


def test_mistyped_selector_does_not_count_against_the_domain(fake_dns):
    result = check(fake_dns, selectors=["bad selector"])
    assert result["checks"]["dkim"]["state"] == "unknown"
    assert result["risk_level"] == "low"


@pytest.mark.parametrize("text, state", [
    ("gone.no", "domain_not_found"), ("slow.no", "unknown"), ("localhost", "invalid_input"), ("", "invalid_input"),
])
def test_domains_without_an_answer_get_a_reason(fake_dns, text, state):
    fake_dns["slow.no"] = TIMEOUT
    result = scan(text)
    assert result["state"] == state
    assert result["reason"]
    assert result["risk_score"] is None
    assert result["checks"] == {}


def test_failed_domains_stay_in_the_output(fake_dns, capsys):
    fake_dns.update({"x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT]})
    assert main(["x.no", "gone.no", "--format", "json", "--no-report"]) == 0
    domains = json.loads(capsys.readouterr().out)["domains"]
    assert [item["state"] for item in domains] == ["ok", "domain_not_found"]


def test_invalid_resolver_is_not_blamed_on_the_domain(capsys):
    assert main(["x.no", "--resolver", "not-an-address", "--no-report"]) == 2
    assert "--resolver" in capsys.readouterr().err


def test_broken_alias_is_not_a_missing_domain(monkeypatch):
    name = dns.name.from_text("x.no")
    response = dns.message.from_text(
        "id 1\nopcode QUERY\nrcode NXDOMAIN\nflags QR\n;QUESTION\nx.no. IN TXT\n"
        ";ANSWER\nx.no. 60 IN CNAME gone.example.\n"
    )

    def resolve(self, text, record_type, lifetime=None):
        if text == "x.no":
            raise dns.resolver.NXDOMAIN(qnames=[name], responses={name: response})
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)
    assert scan("x.no")["state"] == "ok"


# Found, missing and invalid are different.

@pytest.mark.parametrize("record", ["v=spf1; -all", " v=spf1 -all", '"v=spf1 -all"', "v=spf1-all"])
def test_unreadable_spf_is_invalid_not_missing(fake_dns, record):
    spf = check(fake_dns, record)["checks"]["spf"]
    assert (spf["state"], spf["record"]) == ("invalid", record)
    assert [item["code"] for item in spf["findings"]] == ["SPF_RECORD_INVALID"]


@pytest.mark.parametrize("record", ["v=DMARC1 p=reject", "v=dmarc1; p=reject", "p=reject; v=DMARC1"])
def test_unreadable_dmarc_is_invalid_not_missing(fake_dns, record):
    dmarc = check(fake_dns, dmarc=record)["checks"]["dmarc"]
    assert (dmarc["state"], dmarc["record"]) == ("invalid", record)
    assert [item["code"] for item in dmarc["findings"]] == ["DMARC_RECORD_INVALID"]


def test_states_of_plain_answers(fake_dns):
    result = check(fake_dns, "unrelated text")
    assert {name: item["state"] for name, item in result["checks"].items()} == {
        "spf": "missing", "dkim": "unknown", "dmarc": "found"}


def test_findings_name_the_rule(fake_dns):
    finding = check(fake_dns, "v=spf1 foo:bar -all")["checks"]["spf"]["findings"][0]
    assert finding["rule"].startswith("RFC 7208")


# SPF, RFC 7208.

@pytest.mark.parametrize("spf", [
    "v=spf1 a:192.0.2.1 -all",
    "v=spf1 include:localhost -all",
    "v=spf1 ip4:192.0.2.0/255.255.255.0 -all",
    "v=spf1 ip4:192.0.2.0/024 -all",
    "v=spf1 include:%{z}.x.no -all",
    "v=spf1 include:a.no\tmx -all",
    "v=spf1 redirect=a.no redirect=b.no",
    "v=spf1 exp=a.x.no exp=b.x.no -all",
    "v=spf1 include:blåbær.no -all",
])
def test_spf_grammar(fake_dns, spf):
    result = check(fake_dns, spf)["checks"]["spf"]
    assert [item["code"] for item in result["findings"]] == ["SPF_SYNTAX"]
    assert result["state"] == "invalid"


@pytest.mark.parametrize("spf", [
    "v=spf1 exists:%{ir}.%{l1r+-}._spf.%{d} -all",
    "v=spf1 a:mail.x.no. mx:x.no/24//64 -all",
])
def test_spf_grammar_accepts_valid_records(fake_dns, spf):
    extra = {name: ["v=spf1 -all"] for name in ("mail.x.no.",)}
    assert codes(check(fake_dns, spf, **extra), "spf") in ([], ["SPF_MACRO"])


def test_missing_all_is_reported_next_to_a_macro(fake_dns):
    assert codes(check(fake_dns, "v=spf1 include:%{i}.x.no"), "spf") == ["SPF_MACRO", "SPF_ALL_MISSING"]


def test_redirect_to_a_macro_is_not_a_missing_all(fake_dns):
    assert codes(check(fake_dns, "v=spf1 redirect=%{d}.x.no"), "spf") == ["SPF_MACRO"]


def test_malformed_include_name_is_invalid(fake_dns):
    assert codes(check(fake_dns, "v=spf1 include:a..no -all"), "spf") == ["SPF_INCLUDE_INVALID"]


def test_exists_with_a_fixed_name_approves_everyone(fake_dns):
    result = check(fake_dns, "v=spf1 exists:a.no -all", **{"a.no": ["address"]})
    assert codes(result, "spf") == ["SPF_ALL_PERMISSIVE"]


def test_negative_include_of_everyone_rejects_everyone(fake_dns):
    result = check(fake_dns, "v=spf1 -include:a.no +all", **{"a.no": ["v=spf1 +all"]})
    assert codes(result, "spf") == []


@pytest.mark.parametrize("name", ["a" * 60000 + "!", "1" * 60000, "a-" * 30000, ".a" * 30000 + "!", "%{d}" * 15000 + "!"])
def test_huge_records_are_read_quickly(fake_dns, name):
    start = time.monotonic()
    check(fake_dns, f"v=spf1 include:x.{name} -all")
    assert time.monotonic() - start < 2


# DMARC, RFC 9989.

def test_two_records_on_a_subdomain_are_ignored_and_the_parent_is_used(fake_dns):
    fake_dns.update({"a.x.no": ["v=spf1 -all"], "_dmarc.a.x.no": [REJECT, "v=DMARC1; p=none"], "_dmarc.x.no": [REJECT]})
    result = scan_domain("a.x.no")
    assert codes(result, "dmarc") == ["DMARC_MULTIPLE", "DMARC_INHERITED"]
    assert result["risk_level"] == "medium"


def test_two_records_without_a_parent_give_no_protection(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT, "v=DMARC1; p=none"]})
    result = scan_domain("x.no")
    assert codes(result, "dmarc") == ["DMARC_MULTIPLE"]
    assert (result["checks"]["dmarc"]["state"], result["risk_level"]) == ("invalid", "high")


def test_registry_policy_applies_when_the_organisation_has_none(fake_dns):
    fake_dns.update({
        "a.b.x.no": ["v=spf1 -all"],
        "_dmarc.b.x.no": [REJECT],
        "_dmarc.no": ["v=DMARC1; p=none; psd=y"],
    })
    assert "DMARC_POLICY_NONE" in codes(scan_domain("a.b.x.no"), "dmarc")


@pytest.mark.parametrize("tag", ["sp=block", "np=block"])
def test_invalid_subdomain_policy_turns_the_record_off(fake_dns, tag):
    result = check(fake_dns, dmarc=f"{REJECT}; {tag}")
    assert codes(result, "dmarc") == ["DMARC_POLICY_INVALID"]
    assert result["risk_level"] == "high"


@pytest.mark.parametrize("dmarc, state", [
    ("v=DMARC1; rua=mailto:a@x.no", "found"), ("v=DMARC1", "found"), ("v=DMARC1; p=block", "invalid"),
])
def test_missing_policy_counts_as_none_and_is_not_invalid(fake_dns, dmarc, state):
    result = check(fake_dns, dmarc=dmarc)
    assert (result["checks"]["dmarc"]["state"], result["risk_level"]) == (state, "high")


@pytest.mark.parametrize("dmarc", ["v=DMARC1;p=reject;;", "v=DMARC1; p=reject; rua=a@x.no"])
def test_small_mistakes_do_not_turn_the_policy_off(fake_dns, dmarc):
    """RFC 9989 section 4.8: syntax errors after the version are ignored."""
    result = check(fake_dns, dmarc=dmarc)
    assert (result["checks"]["dmarc"]["state"], result["risk_level"]) == ("found", "low")


@pytest.mark.parametrize("tag, risk", [("p=none", "high"), ("adkim=r; adkim=s", "medium")])
def test_repeated_tags_are_invalid(fake_dns, tag, risk):
    result = check(fake_dns, dmarc=f"{REJECT}; {tag}")
    assert codes(result, "dmarc") == ["DMARC_DUPLICATE_TAG"]
    assert result["risk_level"] == risk


def test_version_tag_name_is_not_case_sensitive(fake_dns):
    assert codes(check(fake_dns, dmarc="V=DMARC1; p=reject; rua=mailto:a@x.no"), "dmarc") == []


@pytest.mark.parametrize("policy, pct, risk", [
    ("reject", 0, "medium"), ("quarantine", 0, "high"), ("quarantine", 50, "medium"),
])
def test_pct_falls_back_one_level(fake_dns, policy, pct, risk):
    """RFC 7489 section 6.6.4: mail not selected for reject is still quarantined."""
    assert check(fake_dns, dmarc=f"v=DMARC1; p={policy}; pct={pct}; rua=mailto:a@x.no")["risk_level"] == risk


# DKIM, RFC 6376.

ED25519 = "MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTE="


@pytest.mark.parametrize("record, expected", [
    (f"k=ed25519; p={ED25519}", []),
    (f"k=ed25519; v=DKIM1; p={ED25519}", ["DKIM_RECORD_INVALID"]),
    (f"v=DKIM2; k=ed25519; p={ED25519}", ["DKIM_RECORD_INVALID"]),
    ("v=DKIM1; k=ed25519", ["DKIM_RECORD_INVALID"]),
    (f"v=DKIM1; k=ed25519; p={ED25519}; p={ED25519}", ["DKIM_RECORD_INVALID"]),
    (f"v=DKIM1; k=ed25519; s=other; p={ED25519}", ["DKIM_RECORD_INVALID"]),
    (f"v=DKIM1; k=ed25519; h=sha1; p={ED25519}", ["DKIM_KEY_INVALID"]),
])
def test_dkim_records(fake_dns, record, expected):
    result = check(fake_dns, selectors=["s1"], **{"s1._domainkey.x.no": [record]})
    assert codes(result, "dkim") == expected
    assert result["checks"]["dkim"]["state"] == ("invalid" if expected else "found")
    assert result["checks"]["dkim"]["record"] == record


def test_two_dkim_records_for_one_selector(fake_dns):
    result = check(fake_dns, selectors=["s1"], **{"s1._domainkey.x.no": [f"k=ed25519; p={ED25519}", "p="]})
    assert codes(result, "dkim") == ["DKIM_MULTIPLE"]


# Names.

@pytest.mark.parametrize("text, expected", [
    ("straße.de", "xn--strae-oqa.de"),
    ("https://www.Blåbærøl.no/side?q=1", "www.xn--blbrl-nrai9l.no"),
    ("xn--ls8h.la", "xn--ls8h.la"),
    ("mailto:post@x.no", "x.no"),
])
def test_names_are_encoded_by_the_current_standard(text, expected):
    assert normalize_domain(text) == expected
