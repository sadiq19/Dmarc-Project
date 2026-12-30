# Data Policy Notes

## Data Handling Principles

- **No persistent storage** of customer domain data, except generated reports in `reports/` (see Retention).
- **No logging** of domains or scan results to external services
- **Reports only** saved locally to `reports/` directory (gitignored)
- **In-memory processing** only during scan execution

**Scanner network activity:** The scanner performs only DNS lookups (SPF, DKIM, DMARC records) using the resolver configured in `.env` (`DNS_RESOLVER`, default `8.8.8.8`). No other network requests are made by the scanner itself.

## What We Collect

- Domain names provided by user (CLI args or samples/domains.txt)
- DNS records retrieved during scan (SPF, DKIM, DMARC)
- Derived risk scores and findings

## What We Don't Collect

- Email content or headers
- User credentials
- IP addresses beyond DNS resolution
- Any PII

## Retention

- Reports in `reports/` are user-managed
- No automatic cleanup - user controls retention
- Recommend periodic cleanup of old reports

## Compliance

- GDPR/CCPA: not reviewed by legal. Do not rely on this document for compliance.
- The scanner sends domain names only to the configured DNS resolver. No other data leaves the machine through the scanner.
- The scanner is intended to contain no telemetry or analytics. Verify this in code review once scanner code exists.
