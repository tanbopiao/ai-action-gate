# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.5.x   | ✅ |

## Reporting a Vulnerability

This is a reference implementation intended for review and self-assessment.
If you find a vulnerability, please open a GitHub issue or contact the
maintainer via the repository. Do not include exploit code in public issues.

Known limitations (by design, see README "Known Issues"): the audit chain is
in-memory and unsigned; role boundaries, evidence source tiers and break-glass
independence are self-declared fields that require trusted backends in
production deployments.
