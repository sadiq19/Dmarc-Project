# Architecture

## Overview

Dmarc-Project follows a modular scanner architecture:

```
┌─────────────┐
│   CLI       │  Entry point, argument parsing
└──────┬──────┘
       ▼
┌─────────────┐
│  Scanner    │  Orchestrates SPF, DKIM, DMARC checks
└──────┬──────┘
       ▼
┌─────────────┐
│  Checkers   │  Individual check modules
│  • SPF      │
│  • DKIM     │
│  • DMARC    │
└──────┬──────┘
       ▼
┌─────────────┐
│  Report     │  Text or JSON
└─────────────┘
```

## Components

### Scanner
Main orchestration class that coordinates all checks.

### Checkers
Each checker is a separate module:
- `spf_checker.py` - Validates SPF records
- `dkim_checker.py` - Validates DKIM records
- `dmarc_checker.py` - Validates DMARC policies

### Scoring
`scoring.py` turns the check results into one score and one risk level.

### Report
`cli.py` writes the result as text or JSON.

### MCP server
`mcp_server.py` lets AI agents run the same scan. See [agent.md](agent.md).

## Data Flow

1. User provides domain(s)
2. Scanner resolves DNS records for each domain
3. Checkers analyze records against best practices
4. Results aggregated into risk score
5. The CLI prints the report or writes it to a file

## External Dependencies

- `dnspython` - DNS resolution