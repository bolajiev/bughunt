# Contributing to bughunt

bughunt is a security research skill and local toolkit. Contributions are welcome when they improve safety, correctness, clarity, or maintainability without turning it into a scanner platform or adding unnecessary dependencies.

## Ground rules

- Use only authorized, researcher-owned test data in examples, tests, and issue reports.
- Never include real credentials, live tokens, customer data, or unredacted evidence.
- Do not add network calls, telemetry, auto-installers, or background services to bundled scripts without a compelling, documented need and explicit authorization gates.
- Do not add third-party Python dependencies when the standard library is sufficient.
- Keep `SKILL.md` compact and move detailed methodology into focused references.
- Keep the default posture fail-closed. A validation warning must not silently permit active testing.
- Respect third-party licenses and attribute external sources in `source-index.md`.

## Development setup

Requirements: Python 3.11+, Bash (for shell installers on POSIX), optional PowerShell 5.1+ for Windows script checks, and `git`.

```bash
git clone https://github.com/bolajiev/bughunt.git
cd bughunt
bash scripts/validate.sh
```

Fork the repository on GitHub if you plan to contribute changes.

The project has no install-time Python dependencies. Tests use `unittest` and local temporary files.

## Repository layout

- `.agents/skills/bughunt/SKILL.md` — master agent instructions. Keep under 500 lines and within the progressive-disclosure budget.
- `.agents/skills/bughunt/references/` — methodology and playbooks loaded on demand.
- `.agents/skills/bughunt/scripts/` — deterministic local helpers.
- `.agents/skills/bughunt/assets/templates/` — machine-validated and human templates.
- `scripts/` — installation, uninstallation, and repository validation.
- `tests/` — offline `unittest` suite.
- `docs/` — user and maintainer documentation.
- `examples/fictional-engagement/` — complete offline fictional example used by validation.

## Making a change

1. **Understand the failure.** Reproduce the bug or demonstrate the missing capability. Do not change security checks before understanding why they exist.
2. **Add or update a test.** For matching and validation logic, include both allowed and denied cases. Use synthetic fixture values with clearly fake data.
3. **Implement the smallest change.** Keep functions typed, readable, and documented. Preserve existing CLI contracts unless the change is intentional and documented.
4. **Update documentation and templates.** Inconsistency between template headings and validator constants should fail validation.
5. **Run full validation.**

```bash
bash scripts/validate.sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

6. **Review the diff** for secrets, absolute paths, accidental data, placeholder text, and unrelated changes.

## Coding standards

- Python 3.11+, standard library only.
- Type hints on public functions and non-trivial helpers.
- Clear docstrings explaining purpose and exit codes for scripts.
- Explicit error handling; no bare `except`.
- No hidden network behavior. Imports should not perform network access.
- No hard-coded credentials or personal data.
- No unnecessary dependencies, services, or generated files.
- Use `pathlib.Path` for filesystem paths.
- Output to stdout for data, stderr for errors.
- Scripts that write files should refuse unintended overwrites and never mutate their input.
- Default to denial when authorization, scope, or parsing is ambiguous.

## Security-sensitive changes

Scope matching, authorization gates, redaction, manifest verification, secret detection, and final-report gating are security controls.

For these changes:

- Write denial tests first: suffix lookalikes, invalid ports, encoded traversal, excluded paths, incomplete authorization, missing operation confirmation, symlinks, manifest tampering, unverified findings in final reports, and unredacted secrets.
- Do not weaken completeness or fail-closed behavior for convenience.
- Update the relevant reference and `docs/security-model.md`.
- Note limitations honestly if the new behavior cannot guarantee something.

Report a security issue in bughunt itself through the process in [SECURITY.md](SECURITY.md), not a public issue.

## Adding or changing references

- Keep the file focused on a research decision or methodology.
- Use original wording and link official sources rather than copying them.
- Use the ten-question contract in vulnerability playbooks or an equally explicit structure.
- Keep payload descriptions minimal and benign; no exploit collections, malware, or doxxing guidance.
- Link new references from `SKILL.md` and add them to `REFERENCE_FILES` in `scripts/validate_repo.py`.
- Check relative links with `bash scripts/validate.sh`.

## Adding or changing scripts

- Add `--help` with arguments and exit codes.
- Include tests under `tests/`.
- Register the file in `SCRIPT_FILES` in both `validate_repo.py` and the installed skill documentation.
- For network-capable tools, do not add them to the core skill; document the gate and safe operation in the tool reference. Bundled scripts are expected to be offline.
- Ensure output never contains raw secrets; print counts or redacted values.

## Adding templates

- Keep finding/report section names aligned with validator constants.
- Double-brace uppercase placeholder tokens are allowed only in templates (for example a finding identifier field). Do not copy unresolved placeholders into examples or docs outside templates.
- Frontmatter values must be JSON literals so the in-repo parser can read them.
- Templates should not contain live secrets, real personal data, or real vulnerable targets. Use `.example` reserved names or placeholder tokens.

## Tests and fixtures

- Tests must run offline and use temporary directories for file operations.
- No network access in tests.
- Use synthetic secrets with obvious fake markers; avoid prefixes that look like live provider keys where possible. Some redaction tests necessarily use fake provider-shaped strings and are excluded from the shipped-file secret scan because they live under `tests/`.
- Assert exit codes and error content for CLI tests.
- Test negative behavior at least as carefully as positive behavior.

## Documentation

- Update `README.md` and relevant `docs/` when commands, paths, outputs, or behavior change.
- Keep `CHANGELOG.md` current under an unreleased or new version heading.
- Record standard versions and checked dates in `source-index.md` when you rely on external versions.
- Use Mermaid for architecture diagrams where it improves understanding; validate the syntax by inspection.

## Commit and pull request guidance

- Keep commits focused and explain the reason for security-relevant changes.
- Include tests and docs in the same change.
- State the commands you ran and their results in the pull request description. Do not claim passing checks you did not run.
- Call out limitations, follow-up work, and anything you could not verify (for example PowerShell scripts on a non-Windows host).

## Release checklist

- [ ] `metadata.version` in `SKILL.md` and `version` in `pyproject.toml` match.
- [ ] `CHANGELOG.md` has an entry.
- [ ] `source-index.md` dates/versions are current for changed claims.
- [ ] Full validation passes.
- [ ] Installed-mode validation passes on a staged copy.
- [ ] Installer update/uninstall smoke checks pass in a temporary directory.
- [ ] No secrets or user data are present.
