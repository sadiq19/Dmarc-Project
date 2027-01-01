import json

from dmarc_scanner.report import archive_scans


def sample_result(domain="example.com", record="v=spf1 -all"):
    return {
        "domain": domain,
        "resolver": "8.8.8.8",
        "risk_score": 80,
        "risk_level": "low",
        "checks": {
            "spf": {"status": "pass", "record": record, "findings": []},
            "dkim": {"status": "not_checked", "record": None, "findings": []},
            "dmarc": {"status": "pass", "record": "v=DMARC1; p=reject", "findings": []},
        },
    }


def test_archive_keeps_history_and_generates_standalone_page(tmp_path):
    page = archive_scans([sample_result()], tmp_path)
    archive_scans([sample_result("oda.com")], tmp_path)

    scans = json.loads((tmp_path / "scans.json").read_text(encoding="utf-8"))
    html = page.read_text(encoding="utf-8")
    assert [scan["domain"] for scan in scans] == ["example.com", "oda.com"]
    assert all(scan["scanned_at"] for scan in scans)
    assert "oda.com" in html
    assert "Content-Security-Policy" in html
    assert "https://" not in html


def test_report_escapes_dns_data_before_embedding(tmp_path):
    page = archive_scans([sample_result(record="<script>alert(1)</script>")], tmp_path)
    html = page.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in html
    assert r"\u003cscript\u003ealert(1)\u003c/script\u003e" in html
    assert "textContent" in html
