# Data Policy Register

This register records external services that receive project or runtime data. Services must be reviewed before they are enabled for confidential domains.

| Provider | Data received | Purpose | Date reviewed | Status |
|---|---|---|---|---|
| Google Public DNS | Domain name and resolver query metadata | Default DNS resolution | 2026-11-09 | Reviewed for public/test domains only |

## Rules

- Do not send confidential or client domain lists to a public resolver without approval.
- Use public/test domains for development and demonstrations.
- Re-review resolver terms before changing the default or adding a paid service.
- Reports remain local and must be treated according to the organization's data-handling policy.
