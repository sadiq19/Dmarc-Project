import asyncio
import re
from pathlib import Path

import dns.resolver
import pytest

pytest.importorskip("mcp")
from mcp import Client

from dmarc_scanner import mcp_server, scanner
from dmarc_scanner.advice import ADVICE, RULES, propose_dmarc
from dmarc_scanner.dns import DnsLookupError, resolve_txt


def call(tool, args):
    async def run():
        async with Client(mcp_server.server) as client:
            return await client.call_tool(tool, args)

    return asyncio.run(run())


def fake_dns(monkeypatch, records):
    def resolve(self, name, record_type, lifetime=None):
        values = records.get(str(name))
        if isinstance(values, Exception):
            raise values
        if not values:
            raise dns.resolver.NXDOMAIN()
        return [type("Answer", (), {"strings": [value.encode()]})() for value in values]

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)


def test_check_domain_returns_findings_with_advice(monkeypatch):
    fake_dns(monkeypatch, {"example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1; p=none"]})
    result = call("check_domain", {"domain": "example.com"})
    assert not result.is_error
    findings = result.structured_content["checks"]["dmarc"]["findings"]
    assert findings[0]["code"] == "DMARC_POLICY_NONE"
    assert findings[0]["advice"] == ADVICE["DMARC_POLICY_NONE"]


def test_dns_failure_is_unknown_not_missing(monkeypatch):
    fake_dns(monkeypatch, {"example.com": dns.resolver.NoNameservers()})
    with pytest.raises(DnsLookupError):
        resolve_txt("example.com")
    result = call("check_domain", {"domain": "example.com"})
    assert result.is_error
    assert "unknown" in result.content[0].text


def test_invalid_domain_is_rejected():
    assert call("check_domain", {"domain": "localhost"}).is_error


def test_every_finding_code_has_advice():
    source = "".join(path.read_text() for path in Path(scanner.__file__).parent.glob("*_checker.py"))
    codes = set(re.findall(r'"((?:SPF|DMARC|DKIM)_[A-Z_]+)"', source))
    assert codes == set(ADVICE)
    assert codes == set(RULES)


@pytest.mark.parametrize("email", ["a@b.no; p=none", "nope", "a@b.no,mailto:evil@x.no"])
def test_proposal_rejects_injected_tags(email):
    with pytest.raises(ValueError):
        propose_dmarc("reject", email)


def test_proposal_needs_human_approval():
    result = call("propose_dmarc_record", {"stage": "none", "report_email": "dmarc@example.com"})
    assert result.structured_content["record"] == "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
    assert result.structured_content["needs_human_approval"] is True


def test_http_refuses_to_start_without_key(monkeypatch):
    monkeypatch.delenv("DMARC_MCP_KEY", raising=False)
    assert mcp_server.main(["--http"]) == 2


def test_http_needs_the_right_key():
    testclient = pytest.importorskip("starlette.testclient")
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}
    headers = {"accept": "application/json, text/event-stream"}
    app = mcp_server.build_http_app("k" * 24)
    with testclient.TestClient(app, base_url="http://localhost:8000") as client:
        assert client.post("/mcp", json=body, headers=headers).status_code == 401
        assert client.post("/mcp", json=body, headers={**headers, "x-api-key": "wrong"}).status_code == 401
        assert client.post("/mcp", json=body, headers={**headers, "x-api-key": "k" * 24}).status_code == 200
