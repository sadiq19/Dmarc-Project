# Dmarc-Project

**Can someone send email that looks like it comes from your domain?** Dmarc-Project answers that from public DNS records. It checks SPF, DMARC and, when you give selectors, DKIM. Then it lists the weaknesses and rates the spoofing risk.

```text
$ python -m dmarc_scanner example.no
Domain: example.no
Risk: high (49/100)

SPF: pass
  Record: v=spf1 +a +mx ~all

DKIM: not_checked
  [INFO] DKIM_SELECTORS_NOT_PROVIDED - No DKIM selectors were provided.

DMARC: warning
  Record: v=DMARC1; p=none
  [HIGH] DMARC_POLICY_NONE - DMARC does not enforce message rejection or quarantine.
  [LOW] DMARC_REPORTING_MISSING - Aggregate reporting address (rua) is not configured.
```

SPF passes here, but `p=none` tells receivers to deliver forged mail anyway. That is why the risk is high.

## Requirements

- Python 3.11 or newer
- Network access for DNS queries

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## Usage

```bash
python -m dmarc_scanner example.com
python -m dmarc_scanner example.com --dkim-selector google --dkim-selector default
python -m dmarc_scanner example.com --format json --output reports/example.json
```

Every scan is added to a local archive and the self-contained webpage at
`reports/index.html`. Open that file in a browser to review the latest result
and scan history. The archive is stored in `reports/scans.json`; both files
are gitignored and written with owner-only permissions on supported systems.
Use `--no-report` when a scan should not be retained:

```bash
python -m dmarc_scanner example.com --no-report
```

For multiple domains:

```bash
python -m dmarc_scanner example.com github.com --format json
```

DNS queries use `8.8.8.8` by default. An alternative resolver can be selected:

```bash
python -m dmarc_scanner example.com --resolver 1.1.1.1
```

## Use it from an AI agent

The scanner also runs as an MCP server, so Claude and Microsoft Copilot Studio can use it as a tool. See [docs/agent.md](docs/agent.md).

## Report interpretation

The score starts at 100, and higher is better.

| Check | Fail | Warning |
| --- | --- | --- |
| DMARC | -40 | -20 |
| SPF | -30 | -15 |
| DKIM | -20 | -10 |

The risk level answers the question at the top, and the score is kept in the same range:

| Situation | Risk | Score |
| --- | --- | --- |
| Forged mail gets through: DMARC is missing, invalid or `p=none`, or SPF approves every sender | high | 0 to 49 |
| DMARC blocks forged mail, but there is another high or medium finding | medium | 50 to 79 |
| Only low or info findings, or none | low | 80 to 100 |

DKIM that was not checked does not change the score. If a DNS lookup fails, the scanner reports an error and gives no score, because a failed lookup does not mean that a record is missing.

A report does not prove that an organization is secure or vulnerable. DNS delegation, third-party senders, and historical configuration may affect email delivery.
When any check is marked `not_checked`, the overall result is marked `incomplete`; a score is never a substitute for complete coverage.

## Checks

### SPF

- Missing or multiple SPF records
- Missing or permissive `all` mechanisms, and networks that cover every address
- Invalid syntax
- The limit of 10 DNS lookups, counted through every `include` and `redirect`
- References to domains without a valid SPF record, or to names without an address

### DMARC

- Missing or multiple DMARC records
- Policy inherited from the organization's domain, found with the DNS tree walk in RFC 9989
- `p=none`, `quarantine`, or `reject`
- Policy percentage and test mode (`t=y`)
- Aggregate reporting configuration
- SPF and DKIM alignment modes

### DKIM

- Selector-specific DNS records
- Empty or revoked keys
- Invalid public keys, and RSA keys under 2048 bits

DNS cannot list DKIM selectors. Without `--dkim-selector`, the scanner says that the DKIM status is unknown. It does not guess.

## Privacy

The scanner sends DNS queries for the supplied domains to the configured resolver. Domain names can appear in resolver logs. Generated Reports are local and are not sent to any external service by the scanner.
By default, the scan history persists on disk, so remove or protect the
`reports/` directory when its domain names or DNS records are sensitive.

Do not use public or third-party resolvers for confidential domain lists until their data handling has been reviewed.

## Development

```bash
python -m pip install -e ".[agent,dev]"
pytest
```

The tests use fake DNS answers, so they need no network. GitHub Actions runs them on every pull request and on `main`.

## Accuracy

On 31 December 2026, 57 real domains were scanned with this tool and with [checkdmarc](https://pypi.org/project/checkdmarc/) 6.0.4. The comparison covered SPF validity, DMARC validity and the DMARC policy. The tools agreed on 56 domains. On the last one, checkdmarc rejects a DMARC record because an unrelated text record has the same name. RFC 9989 says to ignore such records, and this tool does.

SPF lookup counts matched on all 52 domains where checkdmarc accepted the SPF record. The queries went through Google Public DNS over HTTPS.

## Limitations

- SPF is read without a real message, so the lookup count is the highest possible. References with macros are reported as not followed.
- The scanner does not check whether an external reporting address has agreed to receive DMARC reports.
- The scanner reads DNS only. It does not send or receive mail.

## AI assistance

This project was developed with help from GitHub Copilot and Claude.
