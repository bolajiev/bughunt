# Architecture

bughunt is a skill package plus a small local toolkit. It does not run a server, daemon, scheduler, or database. The agent reads `SKILL.md`, loads only the references needed for the current decision, and invokes standard-library Python scripts for deterministic checks. Humans can use the same scripts directly.

## 1. Design goals

| Goal | Design choice |
| --- | --- |
| Portable Agent Skill | Standard `SKILL.md` frontmatter, progressive disclosure, relative references, no client-only required fields |
| OpenCode-first support on this machine, portable to Codex/Claude | Native OpenCode `~/.config/opencode/skills` and `.opencode/skills` targets, Codex `.agents/skills`, Claude Code `.claude/skills`, OpenCode compatibility discovery, exact `--dest` escape hatch |
| Fail closed | Scope and authorization guard denies by default; active testing requires every gate |
| Evidence-driven | Status ladder, final-report gate, manifests, section validation |
| Minimal dependencies | Python 3.11+ standard library only; optional tools are external and never bundled |
| No hidden network | Guard/analyzer/redactor/validator/initializer are local-only; no telemetry or downloads |
| Testable | Pure functions for matching, redaction, analysis, hashing, and validation; CLI wrappers; offline fixtures |
| Auditable | Small scripts with explicit arguments, typed code, docstrings, exit codes, and tests |

## 2. Component map

```mermaid
flowchart LR
    subgraph Client["Agent client"]
      A[Agent runtime] --> K[SKILL.md]
      A --> O[agents/openai.yaml]
    end

    subgraph Skill["bughunt skill"]
      K --> R1[engagement / scope refs]
      K --> R2[research playbooks]
      K --> R3[validation / evidence / reporting refs]
      K --> T[templates]
      K --> X[scripts]
    end

    subgraph Local["Local files"]
      E[engagement workspace]
      EV[evidence + manifest]
      F[findings]
      RP[reports]
      H[HAR files]
      SRC[source code / logs]
    end

    R1 --> X
    T --> E
    X --> E
    X --> EV
    X --> F
    X --> RP
    X --> H
    X --> SRC
```

### Skill package (`.agents/skills/bughunt/`)

- **`SKILL.md`** — activation boundaries, safety rules, evidence ladder, modes, workflow, reference routing, script usage, output expectations. Kept compact; specialized content lives in references.
- **`agents/openai.yaml`** — optional Codex/ChatGPT metadata using documented fields only (`interface.display_name`, `short_description`, `brand_color`, `default_prompt`, `policy.allow_implicit_invocation`).
- **`references/`** — 19 on-demand documents. `SKILL.md` links every reference.
- **`assets/templates/`** — JSON and Markdown starting points. Templates are inert data; the agent copies and fills them.
- **`scripts/`** — deterministic local helpers with no network code.

### Repository tooling (`scripts/`)

- `install.sh`, `install.ps1` — stage, validate, then install/update; manifest records shipped files.
- `uninstall.sh`, `uninstall.ps1` — remove only manifest-listed files; preserve extras.
- `validate.sh`, `validate_repo.py` — full repository validation and installed-skill validation.

## 3. Scope and authorization engine

`scope_guard.py` is the most security-critical component. It is a library (`ScopePolicy`, `parse_target`, `normalize_path`, `Decision`) plus a CLI.

### Evaluation pipeline

1. **Parse target:** reject missing/unsupported scheme, missing host, userinfo, backslashes, control characters, leading/trailing whitespace, invalid ports, malformed IPv6, invalid IDNA labels, ambiguous numeric hosts, and malformed percent escapes.
2. **Normalize target:** lowercase/IDNA host, strip trailing root dot, canonicalize IP addresses (including IPv4-mapped IPv6), apply default port, normalize path (iterative percent-decoding, separator cleanup, dot-segment resolution), remove fragment.
3. **Check scope:** protocol and port allowlists; hostname exact/wildcard or IP/CIDR allowlists; excluded hosts/IPs/CIDRs first; normalized path allowlist and excluded paths; stable de-duplicated reasons.
4. **Check mode and gates:**
   - `offline`: never permitted; computes `in_scope` only.
   - `passive`: in-scope + allowed category (default `reconnaissance`) + testing window.
   - `active-safe`: passive gates + complete authorization record + non-empty operation + explicit operation confirmation.
   - `lab`: active-safe gates + `authorization.lab_environment`.
5. **Redirect evaluation:** resolve one `Location` against the source with standard URL joining, then run the same evaluation on the destination.

Reasons are accumulated, so a denied decision explains every failed gate. Exclusions are checked before allow rules and are never overridden. Wildcards are boundary-aware (`host.endswith("." + base)`) and never match the base itself or a misleading suffix such as `example.com.attacker.test`.

### Why no DNS?

DNS resolution would make a local guard depend on network state, time, and resolver behavior. The guard compares what the caller will request. DNS rebinding and CNAME-to-private-IP conditions are explicit limitations documented in the authorization reference. A hostname is never considered authorized merely because it resolves to an in-scope IP.

## 4. Evidence pipeline

```text
raw capture (HAR, text, screenshot)
    │
    ├─ redact_secrets.py ──► sanitized derivative (original preserved)
    ├─ har_analyzer.py ────► metadata summary (no raw bodies; values redacted)
    ├─ evidence_manifest.py ─► SHA-256 manifest (files sorted, symlinks rejected)
    └─ report_validator.py ──► checks references, hashes, secrets, structure
```

### `redact_secrets.py`

- Pure-text regex pipeline plus a recursive JSON/HAR object traversal.
- Text patterns handle line headers, JSON headers, quoted/unquoted key-value forms, JWTs, bearer/basic tokens, URL userinfo, query secret names, private-key blocks, and common provider token shapes.
- JSON traversal handles name/value pairs (`{"name": "Authorization", "value": "..."}`), sensitive key names, camelCase/hyphenated key variants, cookie contexts (all cookie values redacted), and nested text.
- Output path must differ from input; existing output needs `--force`. The original file is never written.
- Heuristics are deliberately conservative and may over-redact; human review remains required.

### `har_analyzer.py`

- Validates HAR structure before processing; enforces input-size and entry-count limits.
- Extracts per-entry method, sanitized URL, headers (sanitized), cookies (values redacted), query list, sanitized body parameter metadata, response status/headers/cookies/content metadata, and redirect URL.
- Aggregates endpoints by `(origin, path, method)` with counts, query parameter names, statuses, and pages.
- Endpoint keys use the raw URL only for parsing origin/path, not for output.
- Body text is never emitted. JSON body field names are collected to a shallow depth; form parameter names are collected; all body values are `[REDACTED]`.
- `--redact-all-values` redacts all query and form values; sensitive defaults still apply.

### `evidence_manifest.py`

- Rejects symlinks and files outside the base directory; relative input paths are interpreted from the base.
- Sorted POSIX relative paths, SHA-256, and sizes; excludes the manifest file when it lies inside scanned roots.
- Verify rescans the manifest `roots` (not arbitrary directories), compares expected vs. actual, and reports missing, changed (hash or size), and extra files.
- Manifest output is JSON; `--force` is required to replace an existing manifest.

### `report_validator.py`

- Parses JSON-literal frontmatter and Markdown H2 sections while ignoring headings inside fenced code blocks.
- Finding gate: required fields/sections, title consistency, timestamp order, status/severity/confidence consistency, evidence rules, manifest hash checks, scope membership for HTTP(S) targets, target path rules, CVSS prefix/metric shape, placeholders, secret scanning in document and text evidence.
- Report gate: required fields/sections, referenced finding files, unique finding IDs, finding validation recursively, final gating.
- `--final` requires verified findings and a final report status for consolidated reports. A report with `report_status: final` is gated even without the flag.

## 5. Engagement initialization

`engagement_init.py` validates its inputs (including an optional scope file via `ScopePolicy`) before creating anything. It creates a new directory (no overwrite), writes the intake metadata and copied templates, and sets authorization to whatever the copied scope says (the blank template is unconfirmed). It never stores credentials and performs no network activity.

## 6. Installation architecture

```text
repo source skill
    │
    ▼
stage directory (same parent as destination)
    │  copy SKILL.md, LICENSE, agents/, references/, scripts/, assets/
    │  remove __pycache__ and .pyc
    │  write .bughunt-install-manifest
    ▼
validate_repo.py --installed <stage>
    │  structure, frontmatter, metadata, links, Python syntax, script --help
    ▼
fresh: atomic rename stage → destination
update: remove obsolete previously-shipped files, copy new files, keep unknown files
```

- Existing destinations are never overwritten without `--update`/`-Update`.
- Symlink destinations are refused to avoid writing through an unexpected link.
- Installed files are tracked in `.bughunt-install-manifest`, which enables selective uninstall and preservation of user-created files.
- Installation validation runs against the staging directory before it becomes active.

## 7. Repository validation

`validate_repo.py` is the single source of truth invoked by `validate.sh` and the installers (installed mode). Full mode checks:

1. Repository structure and required files.
2. Skill structure (references, scripts, templates, license).
3. `SKILL.md` frontmatter constraints and size budget.
4. `agents/openai.yaml` documented field validity.
5. Skill and documentation Markdown links.
6. Python syntax via in-memory compilation (no cache pollution).
7. Script `--help` execution with bytecode writing disabled.
8. Template consistency with the validator and initializer.
9. Placeholder and shipped-file secret scan.
10. Bundled fictional example manifest and final-report validation.
11. Full offline `unittest` suite.

## 8. Design decisions and trade-offs

| Decision | Trade-off |
| --- | --- |
| Standard-library-only Python | No YAML parser; finding metadata uses JSON-literal values, which are valid YAML. Simple frontmatter parsing is enough for our own formats. |
| Scope guard never resolves DNS | Fast, deterministic, offline; cannot detect rebinding/CNAME mismatches. |
| Path allowlists are prefixes, not regexes | Simple and auditable; cannot express arbitrary URL patterns. Use program scope plus human judgment for complex rules. |
| No automatic scanning or tool installation | Safer and portable; researcher must decide and run tools explicitly. |
| Evidence hashing without signatures | Integrity against accidental change and simple tampering; not non-repudiation. |
| Markdown + JSON-literal frontmatter | Human-readable reports and machine validation without third-party dependencies. |
| Manifest-based install/uninstall | Preserves user data; installation tracking is required for clean removal. |
| Compact `SKILL.md` plus many references | Lower context cost; agent must load the right reference, so routing is explicit in `SKILL.md`. |

## 9. Extension points

- Add a focused reference and link it from `SKILL.md` and validation constants.
- Add a template and wire it into `engagement_init.py` or docs.
- Add deterministic checks as a new script with `--help`, typed API, tests, offline behavior, and an entry in `SKILL.md` and `validate_repo.py`.
- Extend categories in `scope.json` without code changes; they are validated by format only.
- Add client install targets after verifying that client's documented skill location.

See [customization.md](customization.md) for procedures.
