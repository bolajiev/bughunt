# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |
| Older versions | No guarantee; update to the latest 1.0.x release |

## Reporting a vulnerability in bughunt

If you find a security issue in bughunt itself—for example a scope-guard bypass, a redaction failure that leaks secrets, unsafe installer behavior, path traversal in a local tool, or a validator bypass that lets an unverified finding pass as final—report it privately.

Preferred channel: use GitHub private vulnerability reporting at https://github.com/bolajiev/bughunt/security/advisories/new (enabled for this repository). If that is unavailable, contact the maintainers through the private channel listed on the repository page. Do not open a public issue with exploit details, live credentials, or personal data.

Include:

- affected version or commit;
- component and file/function;
- minimal reproduction using synthetic, non-live data;
- observed behavior and expected behavior;
- security impact and realistic preconditions;
- any suggested fix or test case.

Do not:

- test against other people's systems, accounts, or data;
- include live secrets, session tokens, or customer data;
- attach unredacted evidence or real HAR files;
- run denial-of-service or destructive tests against project infrastructure.

We aim to acknowledge reports within a few business days, assess severity, and coordinate a fix and disclosure. These timelines are goals, not contractual commitments; the project is volunteer-maintained.

## Scope of project security issues

In scope:

- `scope_guard.py` authorization, hostname, wildcard, IP/CIDR, path-normalization, exclusion, redirect, or testing-window bypasses.
- `redact_secrets.py` failures that leave a known sensitive pattern unredacted or write to the input file.
- `har_analyzer.py` leaking raw bodies, cookie values, or sensitive metadata.
- `evidence_manifest.py` hash, path, symlink, or verification weaknesses.
- `report_validator.py` accepting an unverified, placeholder, or secret-containing final finding/report against the documented rules.
- Installer/uninstaller deleting user data, overwriting without consent, writing through symlinks, or installing unvalidated content.
- `engagement_init.py` overwriting existing directories or creating an active-authorized scope unexpectedly.
- Prompt-injection-resistant behavior is an aspiration, not a guarantee; report reproducible instructions or parser issues that reliably bypass the safety model.

Out of scope for this policy:

- vulnerabilities in third-party tools listed in the catalog (report to their maintainers);
- findings from testing systems where you are not authorized;
- the general limitations documented in [docs/security-model.md](docs/security-model.md), unless you have a concrete bypass beyond them;
- social engineering of maintainers;
- missing hardening that does not affect a documented guarantee.

## Safe harbor for good-faith research

We support good-faith security research on bughunt itself. Do not test third-party systems, real users, or shared infrastructure. Use local copies and synthetic data. We will not pursue action against researchers who follow this policy, avoid privacy violations and service disruption, and give us reasonable time to fix before disclosure.

## Research use disclaimer

bughunt is provided for authorized security research only. It does not grant authorization to test any system. Users are responsible for complying with applicable law, program rules, contracts, and privacy obligations. See [docs/security-model.md](docs/security-model.md) and the authorization reference bundled with the skill.
