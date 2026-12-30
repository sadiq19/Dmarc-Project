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
│  Reporter   │  Generates HTML/JSON reports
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

### Reporter
Generates output in multiple formats (HTML, JSON, text).

## Data Flow

1. User provides domain(s)
2. Scanner resolves DNS records for each domain
3. Checkers analyze records against best practices
4. Results aggregated into risk score
5. Reporter generates output files

## External Dependencies

- `dnspython` - DNS resolution