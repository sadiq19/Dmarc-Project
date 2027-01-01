"""The report, the command line and the AI agent must say the same thing."""
import asyncio
import html
import json
import re
import shutil
import subprocess
from pathlib import Path

import dns.resolver
import pytest

from dmarc_scanner.advice import ADVICE
from dmarc_scanner.cli import main
from dmarc_scanner.report import PAGE, archive_scans, render_page
from dmarc_scanner.scanner import scan

ATTACK = "<script>document.title='hacked'</script><img src=x onerror=\"document.title='hacked'\">"
TIMEOUT = dns.resolver.LifetimeTimeout(timeout=5, errors=[])
RECORDS = {
    "good.no": ["v=spf1 -all"], "_dmarc.good.no": ["v=DMARC1; p=reject; rua=mailto:a@good.no"],
    "bare.no": ["unrelated"],
    "attack.no": [f"v=spf1 {ATTACK}"], "_dmarc.attack.no": [f"v=DMARC1; p={ATTACK}"],
    "partial.no": ["v=spf1 -all"], "_dmarc.partial.no": TIMEOUT,
    "slow.no": TIMEOUT,
}
ANSWERED = ["good.no", "bare.no", "attack.no", "partial.no"]
UNANSWERED = ["slow.no", "gone.no", "localhost", ATTACK]
CHROME = next(filter(None, map(shutil.which, (
    "google-chrome", "chromium", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))), None)


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    def resolve(self, name, record_type, lifetime=None):
        values = RECORDS.get(name)
        if isinstance(values, Exception):
            raise values
        if not values:
            raise dns.resolver.NXDOMAIN()
        return [type("Answer", (), {"strings": [value.encode()]})() for value in values]

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)


def page_data(page: str) -> list[dict]:
    return json.loads(re.search(r'<script id="scan-data"[^>]*>(.*?)</script>', page, re.S)[1])


def test_report_stores_exactly_what_the_scanner_found(capsys):
    domains = ANSWERED + UNANSWERED
    assert main([*domains, "--format", "json"]) == 0
    printed = json.loads(capsys.readouterr().out)["domains"]
    assert printed == [scan(domain) for domain in domains]
    stored = page_data(Path("reports/index.html").read_text(encoding="utf-8"))
    assert stored == json.loads(Path("reports/scans.json").read_text(encoding="utf-8"))
    for item in stored:
        del item["scanned_at"]
    assert stored == printed


def test_agent_gives_the_same_answer():
    pytest.importorskip("mcp")
    from mcp import Client

    from dmarc_scanner import mcp_server

    async def ask(domain):
        async with Client(mcp_server.server) as client:
            return await client.call_tool("check_domain", {"domain": domain})

    for domain in ANSWERED:
        assert asyncio.run(ask(domain)).structured_content == scan(domain)
    for domain in UNANSWERED:
        answer = asyncio.run(ask(domain))
        assert answer.is_error
        assert scan(domain)["reason"] in answer.content[0].text


def test_agent_refuses_to_drop_selectors():
    pytest.importorskip("mcp")
    from mcp.server.mcpserver.exceptions import ToolError

    from dmarc_scanner import mcp_server

    with pytest.raises(ToolError, match="at most"):
        mcp_server.check_domain("good.no", ["a", "b", "c", "d", "e", "f"])


def test_report_explains_every_finding():
    table = PAGE.partition("const descriptions={")[2].partition("\n};")[0]
    assert set(re.findall(r"^([A-Z_]+):\[", table, re.M)) == set(ADVICE)


def test_broken_archive_still_shows_the_result(capsys):
    Path("reports").mkdir()
    Path("reports/scans.json").write_text("not json")
    assert main(["good.no"]) == 2
    assert "Risk: low" in capsys.readouterr().out
    assert Path("reports/scans.json").read_text() == "not json"


def test_control_characters_do_not_reach_the_terminal(capsys):
    RECORDS["esc.no"] = ["v=spf1 \x1b[2J -all"]
    main(["esc.no", "--no-report"])
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert r"\x1b[2J" in output


def rendered(tmp_path, scans) -> tuple[str, str]:
    """Open the page in Chrome. Return the title and the visible part as text."""
    page = tmp_path / "page.html"
    page.write_text(render_page(scans), encoding="utf-8")
    result = subprocess.run(
        [CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", f"--user-data-dir={tmp_path / 'profile'}",
         "--virtual-time-budget=2000", "--dump-dom", page.as_uri()],
        capture_output=True, text=True, timeout=60,
    )
    body = result.stdout
    detail = body.partition('id="scan-detail">')[2].partition("</section>")[0]
    title = re.search(r"<title>(.*?)</title>", body, re.S)[1]
    return title, html.unescape(re.sub(r"<[^>]+>", "\n", detail))


@pytest.mark.skipif(not CHROME, reason="Chrome is not installed")
@pytest.mark.parametrize("domain, expected", [
    ("good.no", ["Lav risiko", "Poeng: 100/100", "Funnet · Bestått", "DKIM er ukjent"]),
    ("bare.no", ["Høy risiko", "Mangler", "No DMARC record was found."]),
    ("attack.no", ["Høy risiko", "Ugyldig", f"v=spf1 {ATTACK}"]),
    ("partial.no", ["Ukjent risiko", "Ingen poeng", "DKIM, DMARC er ukjent", "timeout", "RFC 9989"]),
    ("slow.no", ["Ukjent", "timeout"]),
    ("gone.no", ["Domenet finnes ikke", "does not exist"]),
    ("localhost", ["Ugyldig domenenavn", "fully qualified"]),
    (ATTACK, ["Ugyldig domenenavn", ATTACK]),
])
def test_page_in_a_real_browser(tmp_path, domain, expected):
    title, text = rendered(tmp_path, [scan(domain)])
    assert title == "Dmarc-Project | Lokal rapport"  # The attack would have changed it.
    for part in expected:
        assert part in text
    if domain in ("partial.no", *UNANSWERED):
        assert "Mangler" not in text
        assert "/100" not in text


@pytest.mark.skipif(not CHROME, reason="Chrome is not installed")
def test_page_still_shows_old_archives(tmp_path):
    old = {"domain": "old.no", "resolver": "8.8.8.8", "risk_score": 80, "risk_level": "low", "checks": {
        "spf": {"status": "pass", "record": "v=spf1 -all", "findings": []},
        "dkim": {"status": "not_checked", "record": None, "findings": []}}}
    _, text = rendered(tmp_path, [old])
    for part in ("old.no", "80/100", "Bestått", "DKIM er ukjent"):
        assert part in text
