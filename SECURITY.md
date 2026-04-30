# Security Policy

## Supported Versions

This prototype is currently in its initial version.

| Version | Supported          |
| ------- | ------------------ |
| v0.1.x  | :white_check_mark: |
| < v0.1  | :x:                |

## Reporting a Vulnerability

Security is our top priority. If you identify any vulnerability or potential security flaw in this module, **please do not open a public issue.**

Instead, please report it directly to the lead engineer:

* **Lead Engineer:** Saint Clair
* **Contact:** saintclair.com@gmail.com

We commit to acknowledging your report within 24 hours and providing a resolution plan within 72 hours.

## Engineering Standards & Hardening

To ensure the integrity of the ecosystem, this project follows these mandatory standards:

1.  **Secret Scanning**: Mandatory use of `gitleaks` pre-commit hooks to prevent credential exposure.
2.  **Environment Isolation**: Production credentials are never stored in the repository. We use `.env.example` as a template for local development.
3.  **Data Redaction**: Native heuristics for PII (Personally Identifiable Information) and credential masking in logs.
4.  **Static Analysis**: Continuous monitoring for vulnerable packages and insecure code patterns.

---
*Last updated: April 2026*
