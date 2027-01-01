# Dmarc-Project

**Can someone send email that looks like it comes from your domain?** Dmarc-Project answers that from public DNS records. It checks SPF, DMARC and, when you give selectors, DKIM. Then it lists the weaknesses and rates the spoofing risk.

```text
$ python -m dmarc_scanner example.no
Domain: example.no
Risk: high (49/100)
Incomplete: DKIM is unknown

SPF: found (pass)
  Record: v=spf1 +a +mx ~all

DKIM: unknown (not_checked)
  [INFO] DKIM_SELECTORS_NOT_PROVIDED - DKIM status is unknown. DNS cannot list selectors, so give one to check it. (RFC 6376 section 3.6.2.1)

DMARC: found (warning)
  Record: v=DMARC1; p=none
  [HIGH] DMARC_POLICY_NONE - DMARC does not enforce message rejection or quarantine. (RFC 9989 section 4.7)
  [LOW] DMARC_REPORTING_MISSING - Aggregate reporting address (rua) is not configured. (RFC 9989 section 4.7)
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

Each check also has a state, which says what DNS answered:

| State | Meaning |
| --- | --- |
| `found` | The record exists and is shown |
| `missing` | DNS answered, and there is no record |
| `invalid` | The record exists but breaks the standard. The finding names the rule. |
| `unknown` | It could not be checked. The finding gives the reason. |

A failed lookup never means that a record is missing, and it gives no score. The risk is then `unknown`, unless the other answers already prove that it is high. DKIM without a selector is `unknown` and does not change the score.

A name without any result has the state `domain_not_found`, `unknown` or `invalid_input`, with a reason. It stays in the report and in the JSON output. The exit code is 2 if no name gave a result.

A report does not prove that an organization is secure or vulnerable. DNS delegation, third-party senders, and historical configuration may affect email delivery.
When a check is unknown, `assessment_complete` is false, and the text output and the report say what is missing.

## Checks

### SPF

- Missing or multiple SPF records
- Missing or permissive `all` mechanisms, and networks that cover every address
- Invalid syntax
- The limit of 10 DNS lookups, counted through every `include` and `redirect`
- References to domains without a valid SPF record, or to more than two names without an address

### DMARC

- Missing or multiple DMARC records
- Policy inherited from the organization's domain, found with the DNS tree walk in RFC 9989
- `p=none`, `quarantine`, or `reject`, and invalid or repeated tags
- Policy percentage and test mode (`t=y`)
- Aggregate reporting configuration
- SPF and DKIM alignment modes

### DKIM

- Selector-specific DNS records, and records that break the standard
- Empty or revoked keys
- Invalid public keys, and RSA keys under 2048 bits

DNS cannot list DKIM selectors. Without `--dkim-selector`, the scanner says that the DKIM status is unknown. It does not guess.

## Privacy

The scanner sends DNS queries for the supplied domains to the configured resolver. Domain names can appear in resolver logs. Generated reports are local and are not sent to any external service by the scanner.
By default, the scan history persists on disk, so remove or protect the
`reports/` directory when its domain names or DNS records are sensitive.

Do not use public or third-party resolvers for confidential domain lists until their data handling has been reviewed.

## Development

```bash
python -m pip install -e ".[agent,dev]"
pytest
```

The tests use fake DNS answers, so they need no network. The report is also opened in Chrome, and those tests are skipped if Chrome is not installed. GitHub Actions runs them on every pull request and on `main`.

## Accuracy

On 1 January 2027, 220 different names were scanned through Google Public DNS: Norwegian and foreign domains, large and small, subdomains, names with æ, ø and å, pasted web addresses, names that do not exist and domains with broken DNS.

| Outcome | Names |
| --- | --- |
| Result | 201 |
| The domain does not exist | 11 |
| Unknown, because DNS answered SERVFAIL | 5 |
| Not a domain name | 3 |

The same names were checked with [checkdmarc](https://pypi.org/project/checkdmarc/) 6.0.4, which is written by others.

- **Validity of SPF and DMARC:** the tools disagreed on 2 names, a university's domain and its subdomain, for the same reason. checkdmarc rejects the DMARC record because an unrelated text record has the same name. RFC 9989 section 4.10 says to discard such records, and this tool does.
- **SPF lookup counts:** equal on all 182 names where both tools accept the SPF record.
- **DMARC policy and the domain it comes from:** equal on all 190 names where both tools accept the DMARC record.

Few real records are invalid, so 47 made-up records were compared too. The tools disagreed on 5:

| Record | This tool | checkdmarc | Rule |
| --- | --- | --- | --- |
| `v=spf1 a:192.0.2.1 -all` | invalid | valid, with a warning | RFC 7208 section 12: a name cannot end in a number. Some receivers may be more lenient. |
| `v=spf1 -all foo` | invalid | valid, with a warning | RFC 7208 section 4.6: an error anywhere makes the record fail |
| `V=SPF1 -ALL` | valid | invalid | RFC 7208 section 12: text is not case-sensitive |
| `v=DMARC1;p=reject;;` | valid | invalid | RFC 9989 section 4.8: later syntax errors are ignored |
| `v=DMARC1; p=reject; rua=a@example.com` | valid, with a finding | invalid | RFC 9989 section 4.8 |

DKIM was checked on 21 real selectors. The key sizes matched the Python `cryptography` library on every key that was found.

## Limitations

These results do not prove that every domain gets a correct answer.

- **Receivers decide.** DMARC is a request. A receiving mail server can choose to do something else.
- **SPF is read without a real message**, so the lookup count is the highest possible. References with macros are reported as not followed.
- **DKIM is unknown without a selector.** With one, the scanner checks the published key, not real signatures.
- **Only the given name is checked.** `www.example.com` is not `example.com`. An open SPF record on another subdomain, or a weak `sp` policy for subdomains, is not reported.
- **Lookalike domains and display names** are not covered. SPF, DKIM and DMARC do not stop them.
- **External reporting addresses** are not checked for consent to receive reports.
- **One resolver is used.** A slow network can give `unknown`. Run the scan again.
- The scanner reads DNS only. It does not send or receive mail.

## AI assistance

This project was developed with help from GitHub Copilot and Claude.
