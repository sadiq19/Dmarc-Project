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


def rsa_key(bits):
    """Build a public key in the format DKIM uses. The number is not a safe key."""
    def der(tag, body):
        size = len(body)
        length = bytes([size]) if size < 128 else b"\x82" + size.to_bytes(2, "big")
        return bytes([tag]) + length + body

    number = b"\x00" + ((1 << (bits - 1)) | 1).to_bytes(bits // 8, "big")
    key = der(0x30, der(0x02, number) + der(0x02, b"\x01\x00\x01"))
    algorithm = der(0x30, bytes.fromhex("06092a864886f70d0101010500"))
    return der(0x30, algorithm + der(0x03, b"\x00" + key))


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
        **{name: ["address"] for name in ("one.no", "two.no", "m.no")},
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
    (b"1" * 32, "ed25519", []),
    (b"1" * 31, "ed25519", ["DKIM_KEY_INVALID"]),
    (rsa_key(2048), "rsa", []),
    (rsa_key(1024), "rsa", ["DKIM_KEY_WEAK"]),
    (rsa_key(2048)[:-9], "rsa", ["DKIM_KEY_INVALID"]),
    (b"1" * 300, "rsa", ["DKIM_KEY_INVALID"]),
])
def test_dkim_key_types(fake_dns, key, kind, expected):
    value = base64.b64encode(key).decode()
    fake_dns.update({
        "x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT],
        "s1.mail._domainkey.x.no": [f"v=DKIM1; k={kind}; p={value}"],
    })
    assert codes(scan_domain("x.no", dkim_selectors=["s1.mail"]), "dkim") == expected


@pytest.mark.parametrize("text", ["https://x.no/no/", "x.no/no", "X.NO.", "x.no:443", "post@x.no"])
def test_domain_is_found_in_pasted_text(fake_dns, text):
    fake_dns.update({"x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT]})
    assert scan_domain(text)["domain"] == "x.no"


def test_test_mode_weakens_the_policy(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 -all"], "_dmarc.x.no": [REJECT + "; t=y"]})
    result = scan_domain("x.no")
    assert codes(result, "dmarc") == ["DMARC_TEST_MODE"]
    assert result["risk_level"] == "medium"


def test_missing_spf_is_medium_when_dmarc_blocks_forged_mail(fake_dns):
    fake_dns.update({"x.no": ["unrelated text"], "_dmarc.x.no": [REJECT]})
    assert scan_domain("x.no")["risk_level"] == "medium"


@pytest.mark.parametrize("record", ["v=spf1 +all", "v=spf1 include:open.no -all"])
def test_spf_that_approves_everyone_is_high_risk(fake_dns, record):
    fake_dns.update({"x.no": [record], "open.no": ["v=spf1 +all"], "_dmarc.x.no": [REJECT]})
    result = scan_domain("x.no")
    assert codes(result, "spf") == ["SPF_ALL_PERMISSIVE"]
    assert result["risk_level"] == "high"


def scan_with(fake_dns, spf="v=spf1 -all", dmarc=REJECT, **extra):
    fake_dns.update({"x.no": [spf], "_dmarc.x.no": [dmarc], **extra})
    return scan_domain("x.no")


def test_domain_that_does_not_exist_is_an_error(fake_dns):
    with pytest.raises(ValueError, match="does not exist"):
        scan_domain("misspelled.no")


def test_dkim_is_unknown_without_a_selector(fake_dns):
    result = scan_with(fake_dns)
    assert result["checks"]["dkim"]["status"] == "not_checked"
    assert "unknown" in result["checks"]["dkim"]["findings"][0]["message"]


@pytest.mark.parametrize("spf", [
    "v=spf1 ipv4:192.0.2.1 -all",
    "v=spf1 ip4:192.0.2.300 -all",
    "v=spf1 ip4:2001:db8::1 -all",
    "v=spf1 include: -all",
    "v=spf1 a/33 -all",
    "v=spf1 -all nonsense",
])
def test_invalid_spf_is_reported(fake_dns, spf):
    assert codes(scan_with(fake_dns, spf), "spf") == ["SPF_SYNTAX"]


@pytest.mark.parametrize("spf", [
    "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all",
    "v=spf1 a/24//64 mx//64 a:x.no/28 exp=why.x.no ~ALL",
    "V=SPF1 IP4:192.0.2.1 custom=anything -all",
])
def test_valid_spf_is_not_reported(fake_dns, spf):
    assert codes(scan_with(fake_dns, spf), "spf") == []


def test_spf_network_that_covers_everyone(fake_dns):
    assert codes(scan_with(fake_dns, "v=spf1 ip4:0.0.0.0/0 -all"), "spf") == ["SPF_ALL_PERMISSIVE"]


def test_spf_macro_is_unknown_and_not_an_error(fake_dns):
    assert codes(scan_with(fake_dns, "v=spf1 include:%{d}.spf.no -all"), "spf") == ["SPF_MACRO"]


def test_spf_void_lookups(fake_dns):
    assert codes(scan_with(fake_dns, "v=spf1 a:a.no a:b.no -all"), "spf") == []
    assert codes(scan_with(fake_dns, "v=spf1 a:a.no a:b.no mx:c.no -all"), "spf") == ["SPF_VOID_LOOKUPS"]


def test_spf_mx_limit(fake_dns):
    extra = {"big.no": [f"mx{number}" for number in range(11)]}
    assert codes(scan_with(fake_dns, "v=spf1 mx:big.no -all", **extra), "spf") == ["SPF_MX_LIMIT"]


def test_organisation_policy_wins_over_nearest_parent(fake_dns):
    fake_dns.update({
        "a.b.x.no": ["v=spf1 -all"],
        "_dmarc.b.x.no": ["v=DMARC1; p=none"],
        "_dmarc.x.no": [REJECT],
    })
    assert codes(scan_domain("a.b.x.no"), "dmarc") == ["DMARC_INHERITED"]


def test_psd_tag_marks_the_organisation(fake_dns):
    fake_dns.update({
        "a.b.x.no": ["v=spf1 -all"],
        "_dmarc.b.x.no": [REJECT + "; psd=n"],
        "_dmarc.x.no": ["v=DMARC1; p=none"],
    })
    assert codes(scan_domain("a.b.x.no"), "dmarc") == ["DMARC_INHERITED"]


def test_registry_record_does_not_replace_the_organisation(fake_dns):
    fake_dns.update({
        "a.x.no": ["v=spf1 -all"],
        "_dmarc.x.no": [REJECT],
        "_dmarc.no": ["v=DMARC1; p=none; psd=y"],
    })
    assert codes(scan_domain("a.x.no"), "dmarc") == ["DMARC_INHERITED"]


def test_unrelated_text_next_to_dmarc_is_ignored(fake_dns):
    fake_dns.update({"x.no": ["v=spf1 -all"], "_dmarc.x.no": ["v=spf1 -all", REJECT]})
    assert codes(scan_domain("x.no"), "dmarc") == []


@pytest.mark.parametrize("dmarc, expected, risk", [
    ("v=DMARC10; p=reject", ["DMARC_MISSING"], "high"),
    ("v=DMARC1; rua=mailto:a@x.no", ["DMARC_POLICY_INVALID"], "high"),
    ("v = DMARC1 ; p = reject ; rua = mailto:a@x.no", [], "low"),
    (REJECT + "; pct=50", ["DMARC_PCT_PARTIAL"], "medium"),
    (REJECT + "; pct=0", ["DMARC_PCT_PARTIAL"], "medium"),
    ("v=DMARC1; p=quarantine; t=y; rua=mailto:a@x.no", ["DMARC_POLICY_QUARANTINE", "DMARC_TEST_MODE"], "high"),
    ("v=DMARC1; p=reject; rua=a@x.no", ["DMARC_REPORTING_INVALID"], "low"),
])
def test_dmarc_records(fake_dns, dmarc, expected, risk):
    result = scan_with(fake_dns, dmarc=dmarc)
    assert codes(result, "dmarc") == expected
    assert result["risk_level"] == risk
