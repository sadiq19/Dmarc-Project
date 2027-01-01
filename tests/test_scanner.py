from dmarc_scanner import scanner
from dmarc_scanner.models import CheckResult


def test_unchecked_dkim_makes_overall_assessment_incomplete(monkeypatch):
    monkeypatch.setattr(scanner, "domain_exists", lambda *_: True)
    monkeypatch.setattr(scanner, "analyze_spf", lambda *_: CheckResult("pass"))
    monkeypatch.setattr(
        scanner, "analyze_dkim",
        lambda *_: CheckResult("not_checked"),
    )
    monkeypatch.setattr(scanner, "analyze_dmarc", lambda *_: CheckResult("pass"))

    result = scanner.scan_domain("example.com")

    assert result["risk_score"] == 100
    assert result["risk_level"] == "low"
    assert result["assessment_complete"] is False
