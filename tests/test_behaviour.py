"""Whole scans against fake DNS answers."""
import base64

import dns.resolver
import pytest

from dmarc_scanner import scan_domain
from dmarc_scanner.cli import main

REJECT = "v=DMARC1; p=reject; rua=mailto:reports@x.no"


@pytest.fixture
def fake_dns(monkeypatch):
    records = {}

    def resolve(self, name, record_type, lifetime=None):
        values = records.get(str(name))
        if isinstance(values, Exception):
            raise values
        if not values:
            raise dns.resolver.NXDOMAIN()
        return [type("Answer", (), {"strings": [value.encode()]})() for value in values]

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)
    return records


def codes(result, check):
    return [finding["code"] for finding in result["checks"][check]["findings"]]


def test_well_configured_domain_is_low_risk(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 mx -all"], "_dmarc.x.no": [REJECT]})
    result = scan_domain("x.no")
    assert (result["risk_score"], result["risk_level"]) == (100, "low")


def test_policy_none_is_high_risk_even_with_good_spf(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 +a +mx ~all"], "_dmarc.x.no": ["v=DMARC1; p=none"]})
    result = scan_domain("x.no")
    assert (result["risk_score"], result["risk_level"]) == (49, "high")


def test_quarantine_is_low_risk(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 -all"], "_dmarc.x.no": ["v=DMARC1; p=quarantine; rua=mailto:a@x.no"]})
    assert scan_domain("x.no")["risk_level"] == "low"


@pytest.mark.parametrize("error", [dns.resolver.NoNameservers(), dns.resolver.LifetimeTimeout(timeout=5, errors=[])])
def test_dns_failure_is_an_error_not_a_missing_record(fake_dns, capsys, error):
    fake_dns["x.no"] = error
    assert main(["x.no"]) == 2
    output = capsys.readouterr()
    assert "DNS lookup failed" in output.err
    assert "MISSING" not in output.out


def test_lookups_are_counted_through_includes(fake_dns):
    fake_dns.update({
        "x.no": ["v=spf1 include:a.no include:b.no mx -all"],
        "a.no": ["v=spf1 a mx ptr exists:e.no -all"],
        "b.no": ["v=spf1 +a:one.no +a:two.no ?a/24 mx:m.no -all"],
        "_dmarc.x.no": [REJECT],
    })
    assert codes(scan_domain("x.no"), "spf") == ["SPF_DNS_LOOKUP_LIMIT"]


def test_ten_lookups_are_allowed(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 " + "a " * 10 + "-all"], "_dmarc.x.no": [REJECT]})
    assert codes(scan_domain("x.no"), "spf") == []


def test_include_loop_stops(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 include:x.no -all"], "_dmarc.x.no": [REJECT]})
    assert codes(scan_domain("x.no"), "spf") == ["SPF_DNS_LOOKUP_LIMIT"]


def test_redirect_uses_the_target_policy(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 redirect=_spf.x.no"], "_spf.x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT]})
    assert codes(scan_domain("x.no"), "spf") == []
    fake_dns["_spf.x.no"] = ["v=spf1 +all"]
    assert codes(scan_domain("x.no"), "spf") == ["SPF_ALL_PERMISSIVE"]


def test_include_without_spf_is_reported(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 include:gone.no -all"], "_dmarc.x.no": [REJECT]})
    assert codes(scan_domain("x.no"), "spf") == ["SPF_INCLUDE_INVALID"]


def test_failed_include_lookup_is_unknown_not_invalid(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 include:slow.no -all"], "slow.no": dns.resolver.NoNameservers(), "_dmarc.x.no": [REJECT]})
    assert codes(scan_domain("x.no"), "spf") == ["SPF_INCLUDE_UNKNOWN"]


def test_subdomain_inherits_the_parent_policy(fake_dns):
    fake_dns.update({"mail.x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT]})
    result = scan_domain("mail.x.no")
    assert result["checks"]["dmarc"]["status"] == "pass"
    assert codes(result, "dmarc") == ["DMARC_INHERITED"]


def test_subdomain_policy_overrides_the_main_policy(fake_dns):
    fake_dns.update({"mail.x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT + "; sp=none"]})
    assert "DMARC_POLICY_NONE" in codes(scan_domain("mail.x.no"), "dmarc")


@pytest.mark.parametrize("key, kind, expected", [
    (32, "ed25519", []),
    (31, "ed25519", ["DKIM_KEY_INVALID"]),
    (294, "rsa", []),
    (162, "rsa", ["DKIM_KEY_WEAK"]),
])
def test_dkim_key_types(fake_dns, key, kind, expected):
    value = base64.b64encode(b"1" * key).decode()
    fake_dns.update({
        "x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT],
        "s1.mail._domainkey.x.no": [f"v=DKIM1; k={kind}; p={value}"],
    })
    assert codes(scan_domain("x.no", dkim_selectors=["s1.mail"]), "dkim") == expected


def test_url_is_accepted(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT]})
    assert scan_domain("https://x.no/no/")["domain"] == "x.no"


def test_test_mode_weakens_the_policy(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT + "; t=y"]})
    result = scan_domain("x.no")
    assert codes(result, "dmarc") == ["DMARC_TEST_MODE"]
    assert result["risk_level"] == "medium"


def test_missing_spf_is_medium_when_dmarc_blocks_forged_mail(fake_dns):
    fake_dns["_dmarc.x.no"] = [REJECT]
    assert scan_domain("x.no")["risk_level"] == "medium"


@pytest.mark.parametrize("record", ["v=spf1 +all", "v=spf1 include:open.no -all"])
def test_spf_that_approves_everyone_is_high_risk(fake_dns, record):
    fake_dns.update({"x.no": [record], "open.no": ["v=spf1 +all"], "_dmarc.x.no": [REJECT]})
    result = scan_domain("x.no")
    assert codes(result, "spf") == ["SPF_ALL_PERMISSIVE"]
    assert result["risk_level"] == "high"
