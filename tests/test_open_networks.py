"""SPF records that approve every address without saying +all. RFC 7208 sections 5.3, 5.4 and 5.6."""
import dns.resolver
import pytest

from dmarc_scanner import scan_domain

RECORDS = {
    ("_dmarc.x.no", "TXT"): "v=DMARC1; p=reject; rua=mailto:a@x.no",
    ("x.no", "A"): "192.0.2.1",
    ("x.no", "MX"): "mail.x.no.",
    ("mail.x.no", "A"): "192.0.2.2",
    ("six.x.no", "AAAA"): "2001:db8::1",
    ("lost.x.no", "MX"): "gone.x.no.",
}


def codes(monkeypatch, spf):
    records = {**RECORDS, ("x.no", "TXT"): spf}

    def resolve(self, name, record_type, lifetime=None):
        value = records.get((name.rstrip("."), record_type))
        if isinstance(value, Exception):
            raise value
        if value is None:
            raise dns.resolver.NoAnswer()
        return [type("Answer", (), {"strings": [value.encode()], "exchange": value})()]

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)
    result = scan_domain("x.no")
    return [item["code"] for item in result["checks"]["spf"]["findings"]], result["risk_level"]


@pytest.mark.parametrize("terms", [
    "a/0", "mx/0", "a:x.no/0//64", "a:six.x.no//0", "a:six.x.no/24//0",
    "ip4:0.0.0.0/1 ip4:128.0.0.0/1", "ip4:128.0.0.0/1 -ip4:192.0.2.9 ip4:0.0.0.0/1", "ip6:::/1 ip6:8000::/1",
])
def test_every_address_is_approved(monkeypatch, terms):
    assert codes(monkeypatch, f"v=spf1 {terms} -all") == (["SPF_ALL_PERMISSIVE"], "high")


@pytest.mark.parametrize("terms", [
    "a/24", "a//0", "a:six.x.no/0", "mx:lost.x.no/0", "-a/0", "ip4:0.0.0.0/1", "ip4:0.0.0.0/1 -ip4:128.0.0.0/1",
    "ip4:0.0.0.0/1 ip6:8000::/1",
])
def test_not_every_address_is_approved(monkeypatch, terms):
    assert codes(monkeypatch, f"v=spf1 {terms} -all") == ([], "low")
