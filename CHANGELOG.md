# Changelog

All notable changes to bughunt are documented here. The format is based on Keep a Changelog; versions use semantic versioning.

## [1.1.0] - 2027-01-01

### Added

- Native OpenCode installation targets: `--opencode-user` (`~/.config/opencode/skills/bughunt`), `--opencode-repo` (`<repo>/.opencode/skills/bughunt`), and PowerShell equivalents `-OpenCodeUser` / `-OpenCodeRepo`.
- OpenCode activation and compatibility guidance: `@bughunt` prompt activation, path-derived skill ID, native and compatibility discovery locations, `/reload` behavior, and source-index entries.
- OpenCode uninstall targets in `uninstall.sh` and `uninstall.ps1`.

### Changed

- README, installation, integration, architecture, and troubleshooting docs now present OpenCode as a first-class supported client alongside Codex and Claude Code.

## [1.0.0] - 2027-01-01

### Added

- Agent Skill `bughunt` under `.agents/skills/` with compact `SKILL.md`, documented Codex metadata (`agents/openai.yaml`), progressive reference loading, and output/safety contracts.
- Nineteen research references covering engagement intake, authorization and scope, research workflow, reconnaissance, attack-surface mapping, web/server-side testing, API security, authentication/sessions, authorization/access control, business logic, client-side security, cloud/configuration, source review, validation, evidence management, severity, reporting, tool integrations, and a versioned source index.
- Fail-closed authorization and scope engine (`scope_guard.py`) with four modes (`offline`, `passive`, `active-safe`, `lab`), exact and wildcard host matching, IP/CIDR support, exclusions, protocols, ports, path prefixes, IDNA/normalized path matching, testing windows, category gates, operation confirmation, and redirect destination checks.
- Engagement workspace initializer (`engagement_init.py`) with unconfirmed default scope, templates, checklist, evidence log, and no-overwrite behavior.
- Offline HAR analyzer (`har_analyzer.py`) with redacted metadata output, body omission, configurable full query/form redaction, and aggregation.
- Secret redactor (`redact_secrets.py`) for headers, cookies, tokens, JWTs, private keys, URL credentials, query secrets, common provider tokens, text, JSON, and HAR; original files are never overwritten.
- Evidence manifest generator/verifier (`evidence_manifest.py`) with sorted POSIX paths, SHA-256, size, symlink rejection, and missing/changed/extra detection.
- Finding and report validator (`report_validator.py`) with JSON-literal frontmatter, required section checks, status/severity/timestamp rules, scope membership, evidence and manifest checks, placeholder/secret detection, and final-report gating.
- Templates for scope, engagement metadata, findings, consolidated reports, evidence logs, and a testing checklist.
- Safe install, update, uninstall, and validation tooling for Linux/macOS (`install.sh`, `uninstall.sh`, `validate.sh`) and Windows PowerShell (`install.ps1`, `uninstall.ps1`), plus shared Python repository validation (`validate_repo.py`).
- Offline `unittest` suite covering scope boundaries, redirects, malformed targets, modes, testing windows, HAR analysis, redaction, manifests, engagement initialization, report validation, and secret/placeholder detection.
- Documentation, Mermaid architecture diagrams, a complete fictional offline engagement example, fictional finding and final report, and source version tracking.
