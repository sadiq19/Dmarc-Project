# Dmarc-Project

Dmarc-Project checks a domain's SPF and DMARC DNS records and, when selectors are supplied, its DKIM records. It summarizes authentication weaknesses and assigns a spoofing-risk score.

## Requirements

- Python 3.10 or newer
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

## Report interpretation

The risk score starts at 100 and is reduced for missing or weak checks:

- Missing SPF: -30
- Missing DMARC: -40
- Missing or unverified DKIM: -20
- Warnings reduce the score for partial or advisory findings

A report does not prove that an organization is secure or vulnerable. DNS delegation, third-party senders, and historical configuration may affect email delivery.
When any check is marked `not_checked`, the overall result is marked `incomplete`; a score is never a substitute for complete coverage.

## Checks

### SPF

- Missing or multiple SPF records
- Missing or permissive `all` mechanisms
- Approximate DNS lookup limit risk

### DMARC

- Missing or multiple DMARC records
- `p=none`, `quarantine`, or `reject`
- Policy percentage
- Aggregate reporting configuration
- SPF and DKIM alignment modes

### DKIM

- Selector-specific DNS records
- Empty or revoked keys
- Clearly undersized or invalid public keys

DKIM results are not checked unless at least one `--dkim-selector` is supplied.

## Privacy

The scanner sends DNS queries for the supplied domains to the configured resolver. Domain names can appear in resolver logs. Generated Reports are local and are not sent to any external service by the scanner.
By default, the scan history persists on disk, so remove or protect the
`reports/` directory when its domain names or DNS records are sensitive.

Do not use public or third-party resolvers for confidential domain lists until their data handling has been reviewed.

## Development

```bash
python -m pip install -r requirements.txt
python -m pip install pytest
pytest
```