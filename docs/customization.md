# Customization

bughunt is intentionally small so a solo researcher or team can adapt it. Keep customizations in a fork or a separate overlay skill; installed copies are replaced on update for shipped paths.

## 1. Choose a customization strategy

| Goal | Recommended approach |
| --- | --- |
| Program-specific rules or preferences | Put them in that engagement's `engagement.json`, `scope.json`, and research log, not in the global skill |
| Team-specific methodology | Fork the repository, modify references, and install from your fork |
| Extra helper scripts | Add them in your fork with tests, or keep a separate internal skill that the team loads alongside |
| Different install path | Use `--dest` or `--codex-repo`; no code change needed |
| Different activation behavior in Codex | Copy `agents/openai.yaml` and set `policy.allow_implicit_invocation: false` in your fork if you prefer explicit-only invocation |
| Additional tooling | Add a reference section or a new tool note; do not add automatic network calls to existing scripts |

Do not store organization secrets, live target data, or engagement evidence inside the installed skill directory. Keep engagement workspaces in a separate research repository.

## 2. Add or modify a research reference

1. Create or edit a Markdown file under `.agents/skills/bughunt/references/`.
2. Keep it focused; move only content needed for a decision into it.
3. Link it from `SKILL.md` in the reference routing table and, where appropriate, from related references.
4. If it is a new file, add it to `REFERENCE_FILES` in `scripts/validate_repo.py`.
5. Run `bash scripts/validate.sh`.

Guidelines:

- Write original explanations; attribute external sources in [source-index.md](../.agents/skills/bughunt/references/source-index.md).
- Use the contract labels used by existing playbooks (meaning, why, causes, where, preconditions, safe testing, evidence, false positives, impact, reporting) or a comparably explicit structure.
- Keep dangerous payload collections out. Describe the minimal benign proof and stop conditions.
- Prefer tables and short sections over long prose.
- Link relative files with `../`/`./` paths that exist; the validator checks them.

## 3. Add or modify a template

Templates live in `.agents/skills/bughunt/assets/templates/`.

### Finding template

The validator compares the finding template's H2 sections to `report_validator.FINDING_SECTIONS`. To add a field or section:

1. Update the template.
2. Update `FINDING_SECTIONS` or `FINDING_REQUIRED_META`/optional fields in `scripts/report_validator.py`.
3. Update tests in `tests/test_report_validator.py`.
4. Update documentation in `docs/usage.md` and the report-writing reference.
5. Run validation.

Do not use double-brace uppercase placeholder tokens in non-template docs or examples; the validator flags unresolved placeholders outside templates. Placeholder tokens are accepted in template files.

### Scope template

If you add fields used by the guard:

1. Add them to `assets/templates/scope.json`.
2. Validate and consume them in `scope_guard.ScopePolicy`.
3. Add positive/negative tests.
4. Document semantics and failure behavior.

Unknown JSON fields are currently ignored by the guard. If you add a field that should affect authorization, ignoring it would be unsafe; consume it explicitly or reject it.

### Report template

Report sections are compared to `report_validator.REPORT_SECTIONS`. Keep `report_status: "draft"` in the template. The initializer and tests should remain able to load the template as a draft.

### Engagement template

`engagement_init.py` copies this file and fills identity fields. Keep `status: "intake"` and empty account lists. If you add intake fields, make sure initialization still produces valid JSON and update `_check_templates` in `validate_repo.py` if the fields are required.

## 4. Add a scope category

Testing categories are free-form lowercase slugs matching `^[a-z0-9][a-z0-9-]{0,62}$`. No code change is needed to use a custom category in a scope file; add it to `testing.allowed_categories` in that engagement.

Guidance:

- Name the activity, not a tool: `authorization`, `business-logic`, `injection`, `cloud-configuration`.
- If a program prohibits a class, add that category to `forbidden_categories`.
- Categories are checked per operation. A category allowed once is not a blanket authorization; the guard still requires scope, mode, and operation confirmation.

## 5. Change scope matching behavior

Scope matching is security-critical. Treat any change as a code and test project.

1. Read `ScopePolicy`, `parse_target`, `normalize_path`, and `_scope_problems` in `scripts/scope_guard.py`.
2. Define the desired behavior as tests first, especially denial cases: boundary lookalikes, encoded traversal, excluded paths, port/scheme mismatch, IDN, redirect.
3. Modify the implementation.
4. Add tests to `tests/test_scope_guard.py` for both allowed and denied cases.
5. Update the authorization reference and this documentation if semantics change.
6. Run `bash scripts/validate.sh`.

Avoid adding network access, raw substring checks, wildcard regexes built from user input, or "warnings" that still return `permitted: true`.

## 6. Add a helper script

A new script should:

- use Python 3.11+ standard library where practical;
- make no network requests unless `SKILL.md` explicitly labels it as a network tool with an authorization gate (prefer not adding network scripts to the core skill);
- provide `--help`, clear arguments, typed functions where useful, and stable exit codes (`0` success, `1` refused/negative, `2` input/usage error);
- never print secret values or write to its input file;
- avoid hidden dependencies, background services, and telemetry;
- have tests under `tests/`;
- be added to `SCRIPT_FILES` in `scripts/validate_repo.py` and listed in `SKILL.md`.

If it is a network-capable tool, the skill must state that it requires explicit scope and active-testing confirmation. The bundled validation checks `--help` only; it does not prove network safety.

## 7. Change report validation rules

The validator is the final gate for confirmed findings. Changes can invalidate existing reports, so:

1. Adjust the template and `report_validator.py` together.
2. Add tests for both a valid document and each new rejection reason.
3. Keep the rule that unverified findings cannot enter final reports.
4. Keep `--final` behavior aligned with `report_status: "final"`.
5. Update the finding format tables in `docs/usage.md` and the report-writing reference.
6. Validate the bundled fictional example.

Do not weaken a rule solely to make a specific finding pass. If a rule is too strict for a legitimate case, add a narrowly scoped, tested representation (for example a new optional metadata field) and document it.

## 8. Customize evidence handling

- Add program-specific redaction patterns to the global `redact_secrets.py` only if they are safe generally. Otherwise add a local post-processing script or a separate internal check that preserves the original.
- If you add redaction patterns, add tests with synthetic fixtures and verify idempotence (`redact_text(redact_text(x)) == redact_text(x)`).
- Never make the redactor overwrite its input. Keep output collision refusal.
- If your organization uses different evidence retention, document it in the engagement record rather than hardcoding it. The tool has no scheduler and cannot enforce retention.

## 9. Customize Codex metadata

`agents/openai.yaml` uses documented fields only:

```yaml
interface:
  display_name: "bughunt"
  short_description: "Evidence-driven bug bounty research with authorization gates"
  brand_color: "#0F766E"
  default_prompt: "Use $bughunt to initialize an authorized engagement, validate scope, and plan the next evidence-driven test."
policy:
  allow_implicit_invocation: true
```

You may change display strings, brand color, or `allow_implicit_invocation`. If you add `icon_small`/`icon_large`, add the referenced files under `assets/`; the validator checks the paths. Do not add fields that the client documentation does not support. Keep `SKILL.md` `name` equal to `bughunt` unless you also rename the directory and update installation paths.

## 10. Adapting for a team

Recommended team setup:

1. Fork bughunt under your organization's namespace.
2. Add team-specific references (for example approved tool configurations, internal disclosure contacts, escalation paths).
3. Keep engagement data in a separate private repository with `.gitignore` for `evidence/raw/`, `*.har`, secrets, and unredacted captures.
4. Install a pinned release into user or repository skill directories.
5. Run `bash scripts/validate.sh` in CI before releasing changes.
6. Record source versions and last-checked dates in `source-index.md` whenever standards change.

Do not check live target data, raw evidence, or credentials into the skill repository.

## 11. Localization and writing style

- References are written in English; you may translate in a fork.
- Keep section headings required by validators (`FINDING_SECTIONS`, `REPORT_SECTIONS`) exactly as parsed unless you update code and tests together.
- Keep frontmatter keys unchanged for compatibility.
- Report prose can be in the researcher's language if the program accepts it; field names and status values remain the machine-readable English tokens.
- Preserve the distinction between demonstrated and inferred impact in any language.

## 12. Versioning customizations

When changing behavior, update:

- `metadata.version` in `SKILL.md` and `version` in `pyproject.toml` (keep them aligned);
- `CHANGELOG.md` with a concise entry;
- tests and docs affected;
- `source-index.md` if external standards or versions changed.

The installer reads the version from `SKILL.md` for its manifest output. Keep quoted JSON string syntax in the metadata block so validation can parse it.
