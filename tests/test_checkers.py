from dmarc_scanner.dmarc_checker import analyze as analyze_dmarc
from dmarc_scanner.spf_checker import analyze as analyze_spf


class StubResolver:
    timeout = 5

    def __init__(self, records):
        self.records = records

    def resolve(self, name, record_type, lifetime=None):
        class Answer:
            strings = [record.encode("utf-8") for record in self.records.get(name, [])]

        if not Answer.strings:
            raise dns.resolver.NXDOMAIN()
        return [Answer()]


import dns.resolver


def test_missing_spf_fails():
    result = analyze_spf("example.com", StubResolver({}))
    assert result.status == "fail"
    assert result.findings[0].code == "SPF_MISSING"


def test_permissive_spf_warns():
    resolver = StubResolver({"example.com": ["v=spf1 +all"]})
    result = analyze_spf("example.com", resolver)
    assert result.status == "warning"
    assert any(finding.code == "SPF_ALL_PERMISSIVE" for finding in result.findings)


def test_dmarc_reject_passes_when_complete():
    resolver = StubResolver({
        "_dmarc.example.com": ["v=DMARC1; p=reject; pct=100; rua=mailto:reports@example.com"]
    })
    result = analyze_dmarc("example.com", resolver)
    assert result.status == "pass"
