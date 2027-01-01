# bughunt

**An evidence-driven AI bug bounty research skill.** bughunt helps authorized researchers and application security engineers understand an application, map its attack surface, form realistic hypotheses, validate them safely, preserve reproducible evidence, and write reports a triager can act on.

It is not a scanner, a dashboard, a SaaS platform, or an autonomous hacking bot. It is an [Agent Skills](https://agentskills.io/specification)-compatible skill with a compact master instruction file, focused research playbooks, fail-closed helper scripts, templates, tests, and installation tooling. Everything runs locally with Python 3.11+ and the standard library; no paid API, cloud GPU, database, or hosted backend is required.

> **Authorization first.** bughunt is for authorized security research only. It treats unknown authorization as "no active testing" and never treats a public website, a discovered asset, or a supplied URL as permission.

## What it does

| Capability | What bughunt provides |
| --- | --- |
| Engagement setup | Guided intake, explicit authorization record, engagement workspace initializer |
| Scope enforcement | Fail-closed URL, hostname, wildcard, IP/CIDR, protocol, port, path, exclusion, redirect, category, and testing-window checks |
| Research methodology | Six-phase workflow, evidence ladder, reasoning blocks, prioritization, stop conditions |
| Security playbooks | 19 references covering web, API, GraphQL, auth/sessions, access control, business logic, client-side, cloud, source review, validation, evidence, severity, reporting, tools, and sources |
| Evidence handling | Offline HAR analysis, secret redaction, SHA-256 manifests, verification, redacted evidence templates |
| Reporting | Individual finding format, multi-finding report format, placeholder/secret checks, final-report gating, platform-neutral submission guidance |
| Tool awareness | Catalog of Burp Suite, ZAP, Nmap, Nuclei, httpx, Subfinder, Amass, Katana, ffuf, curl, jq, Semgrep, Gitleaks, browser devtools, and Python with network/permission notes |
| Installation | OpenCode, Codex, and Claude Code user/repository installs, generic client destination, safe update/uninstall, Windows PowerShell scripts |

## Core principles

- **Evidence over assumptions.** A scanner alert, a header, or a plausible code path is a lead, not a finding.
- **Manual reasoning alongside automation.** Start from a falsifiable hypothesis and choose the least intrusive check.
- **Deep investigation over indiscriminate scanning.** Do not call every vulnerability relevant to every application.
- **Minimal-impact testing.** Use researcher-owned accounts, objects, and data. Stop at the first sign of third-party data.
- **Reproducible findings.** Numbered steps, a baseline, actual evidence, and explicit limitations.
- **No fabricated vulnerabilities or severity.** Only verified findings enter a final report.
- **Explicit authorization before active testing.**

## Architecture

```mermaid
flowchart TB
    R[Researcher or agent] --> S[SKILL.md<br/>master orchestrator]
    S -->|routes by task| REF[references/<br/>19 focused playbooks]
    S -->|creates from| TPL[assets/templates/<br/>scope, engagement, finding, report]
    S -->|gates and checks| SCR[scripts/<br/>standard-library Python]

    SCR --> SG[scope_guard.py<br/>authorization + scope]
    SCR --> EI[engagement_init.py<br/>workspace]
    SCR --> HA[har_analyzer.py<br/>offline HAR metadata]
    SCR --> EM[evidence_manifest.py<br/>SHA-256 manifests]
    SCR --> RS[redact_secrets.py<br/>redaction]
    SCR --> RV[report_validator.py<br/>final-report gate]

    SG --> MODE{Mode gate<br/>offline / passive / active-safe / lab}
    MODE -->|denied| STOP[Stop and explain]
    MODE -->|permitted| WORK[Scoped research]
    WORK --> EV[Sanitized evidence]
    EV --> MAN[Verified manifest]
    MAN --> REP[Validated finding or report]
```

The skill uses progressive disclosure: `SKILL.md` stays compact, references load only when a task needs them, and templates/scripts are used as deterministic tools. Read [docs/architecture.md](docs/architecture.md) for component details.

## Repository layout

```text
bughunt/
├── README.md
├── LICENSE
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── .gitignore
├── pyproject.toml
├── Makefile
├── .agents/
│   └── skills/
│       └── bughunt/
│           ├── SKILL.md
│           ├── agents/openai.yaml
│           ├── references/          # 19 research and methodology references
│           ├── scripts/             # 6 offline helper scripts
│           └── assets/templates/    # scope, engagement, finding, report, logs, checklist
├── docs/                            # 8 user and maintainer guides
├── tests/                           # offline unittest suite
├── scripts/                         # install, uninstall, validation
└── examples/
    └── fictional-engagement/        # complete fictional offline example
```

## Requirements

- Python **3.11+** for the bundled scripts (standard library only).
- A POSIX shell (Linux, macOS, WSL, Git Bash) for the shell installers, or Windows PowerShell 5.1+ for the PowerShell installers.
- An Agent Skills-compatible client for agent use, with first-class support for OpenCode and Codex.
- Optional security tools are never required and never installed automatically.

## Installation

Clone the repository (or download a release archive) and run the installer from its root:

```bash
git clone https://github.com/bolajiev/bughunt.git
cd bughunt
```

### OpenCode

OpenCode discovers native skills at `~/.config/opencode/skills/<id>/SKILL.md` for global use and `.opencode/skills/<id>/SKILL.md` for a project. It also reads global and project `.claude/skills` and `.agents/skills` compatibility directories.

```bash
# Global install for every OpenCode project
./scripts/install.sh --opencode-user

# Project-local install for one repository
./scripts/install.sh --opencode-repo /path/to/your/repo
```

On Windows PowerShell:

```powershell
.\scripts\install.ps1 -OpenCodeUser
.\scripts\install.ps1 -OpenCodeRepo C:\path\to\your\repo
```

Inside the bughunt repository, OpenCode also discovers `.agents/skills/bughunt` automatically through its compatibility search. The global install makes it available outside this repository.

### Codex

Codex reads repository skills from `.agents/skills/` and user skills from `~/.agents/skills/`.

```bash
# User-wide install to ~/.agents/skills/bughunt/
./scripts/install.sh --codex-user

# Repository-local install for your engagement repository
./scripts/install.sh --codex-repo /path/to/your/repo
```

On Windows PowerShell:

```powershell
.\scripts\install.ps1 -CodexUser
.\scripts\install.ps1 -CodexRepo C:\path\to\your\repo
```

The installer validates a staging copy, records a manifest, and refuses to overwrite an existing installation unless you pass `--update` (or `-Update`). Extra files are preserved on update and uninstall.

### Claude Code

Claude Code documents personal skills at `~/.claude/skills/<name>/` and project skills at `.claude/skills/<name>/`.

```bash
./scripts/install.sh --claude-user
./scripts/install.sh --claude-repo /path/to/your/repo
```

### Other compatible clients

Use the destination directory required by your client's documentation. `--dest` (or `-Destination`) is the **exact** skill directory, not its parent:

```bash
./scripts/install.sh --dest /path/to/skills/bughunt
```

For repository-scoped clients that read `.agents/skills/`, use `--codex-repo` or `--dest <repo>/.agents/skills/bughunt`. Do not assume a client reads a path it does not document.

### Update, verify, and uninstall

```bash
git pull
./scripts/install.sh --opencode-user --update   # refresh shipped files; extra files stay
./scripts/install.sh --codex-user --update
./scripts/install.sh --opencode-user --help

./scripts/uninstall.sh --opencode-user          # removes only files from the install manifest
```

```powershell
.\scripts\install.ps1 -OpenCodeUser -Update
.\scripts\uninstall.ps1 -OpenCodeUser
```

Installed extras (for example an `engagements/` directory) are counted and preserved by uninstall. If an installation has no manifest, uninstall refuses to delete files and asks you to review the directory manually. OpenCode and Codex generally detect local skill changes automatically; use `/reload` in OpenCode or restart the client if the skill does not appear. Full details, including manual installation, are in [docs/installation.md](docs/installation.md).

## Activation

In **OpenCode**, mention the skill ID in your prompt:

```text
@bughunt Start an engagement intake for the authorized program I pasted below. Do not run any active tests until scope and authorization are recorded.
```

OpenCode can also load it automatically when your request matches the description. If it does not appear, run `/reload`.

In **Codex**, activate explicitly with:

```text
$bughunt
```

For example:

```text
$bughunt Start an engagement intake for the authorized program I pasted below. Do not run any active tests until scope and authorization are recorded.
```

You can also type `/skills` in Codex to select the skill. In **Claude Code**, use `/bughunt`. Codex CLI 0.176.0 and later omit skill descriptions from the initial list by default, so explicit `$bughunt` activation is the most reliable method. The skill may also be selected implicitly when your request matches its description.

## Quick start

1. **Initialize a workspace**

   ```bash
   python3 .agents/skills/bughunt/scripts/engagement_init.py \
     --workspace engagements/acme \
     --name "Acme Public Program" \
     --platform "Example Platform" \
     --researcher "Your Handle"
   ```

   This creates `engagement.json`, `scope.json`, evidence/finding/report/note folders, and a workspace README. Nothing is authorized by creation.

2. **Complete intake and scope** from the current published program rules. Record authorization evidence; do not set `confirmed` until it is real.

3. **Check scope before any network activity**

   ```bash
   python3 .agents/skills/bughunt/scripts/scope_guard.py \
     --scope engagements/acme/scope.json \
     --mode passive \
     --url https://app.example.com/
   ```

   Exit code `0` means permitted for that mode; `1` means denied (stop); `2` means malformed input or scope (stop and fix).

4. **Run a specific active-safe check only after all gates pass**

   ```bash
   python3 .agents/skills/bughunt/scripts/scope_guard.py \
     --scope engagements/acme/scope.json \
     --mode active-safe \
     --category authorization \
     --operation "Compare two researcher-owned objects" \
     --operation-confirmed \
     --url https://api.example.com/v1/orders/1001
   ```

5. **Ask the agent to continue with the scoped research loop** using the reasoning block: observation, hypothesis, reasoning, validation, scope/risk, expected evidence, result, next step.

6. **Redact, hash, and validate**

   ```bash
   python3 .agents/skills/bughunt/scripts/redact_secrets.py \
     evidence/raw/response.txt --output evidence/E-001-response.txt
   python3 .agents/skills/bughunt/scripts/evidence_manifest.py \
     evidence --base-dir engagements/acme --output engagements/acme/manifest.json
   python3 .agents/skills/bughunt/scripts/evidence_manifest.py \
     --verify engagements/acme/manifest.json --base-dir engagements/acme
   python3 .agents/skills/bughunt/scripts/report_validator.py \
     engagements/acme/findings/BF-001.md --base-dir engagements/acme --final
   ```

The complete command reference is in [docs/usage.md](docs/usage.md).

## Engagement initialization

`engagement_init.py` creates a new directory only and refuses to overwrite one. It copies `engagement.json`, `scope.json`, the checklist, evidence log, and a research log, and creates `evidence/raw/`, `evidence/`, `findings/`, `reports/`, and `notes/`. Authorization starts unconfirmed. A supplied `--scope-file` is validated before the workspace is created.

The workspace structure and intake fields are described in [docs/usage.md](docs/usage.md) and the agent-facing [engagement intake reference](.agents/skills/bughunt/references/engagement-intake.md).

## Scope configuration

Scope is a JSON file validated by `scope_guard.py`. It supports:

- exact domains and explicit subdomains (apex does not imply subdomains);
- wildcard subdomains (`*.base` matches subdomains at any depth, never the base itself);
- IP addresses and strict CIDR ranges;
- excluded hosts, wildcards, IPs, and CIDRs that always win;
- required protocol, port, and path-prefix restrictions;
- segment-aware excluded paths;
- testing windows with timezone-aware timestamps;
- allowed and forbidden testing categories;
- authorization confirmation and lab designation.

The guard never resolves DNS, never makes requests, normalizes Unicode/IDNA hostnames and paths (including encoded traversal), rejects ambiguous hosts and userinfo, and fails closed. Redirect `Location` values are checked separately and must pass the same mode and scope gates. Unknown authorization disables active testing. A theoretical in-scope URL is not active permission; `active-safe` also needs a confirmed operation and allowed category.

Full schema semantics, matching rules, CLI examples, and limitations are in the [authorization and scope reference](.agents/skills/bughunt/references/authorization-and-scope.md). The blank machine-readable template is [scope.json](.agents/skills/bughunt/assets/templates/scope.json).

## Research workflow

| Phase | Output |
| --- | --- |
| A. Intake | Rules, authorization, scope, accounts, mode |
| B. Reconnaissance | Discovered vs. authorized asset inventory from permitted sources |
| C. Surface analysis | Entry points, inputs, roles, ownership, sensitive operations, trust boundaries |
| D. Hypotheses | Component, boundary, why it might exist, preconditions, safest validation, expected impact/evidence |
| E. Validation | Reproduced or rejected with minimal-impact tests and sanitized artifacts |
| F. Reporting | Verified findings, severity, remediation, limitations, final report |

Statuses are `theoretical`, `suspected`, `candidate`, `reproduced`, and `verified`. Only `verified` findings can enter a final report. Scanner results and theoretical weaknesses are never promoted to confirmed vulnerabilities.

Read [docs/workflow.md](docs/workflow.md) and the agent-facing [research workflow](.agents/skills/bughunt/references/research-workflow.md).

## Evidence workflow

- Preserve originals under `evidence/raw/` or outside the repository; never edit originals.
- Use `redact_secrets.py` on copies. It redacts common credentials, cookies, tokens, JWTs, private keys, URL userinfo, and sensitive query parameters; it never overwrites the input. Manual review is still required because heuristic redaction cannot catch every secret format or image content.
- Use `har_analyzer.py` on local HAR files. It extracts endpoints, methods, parameter names, and metadata; raw bodies are never emitted; cookies and sensitive values are redacted by default; `--redact-all-values` redacts all query and form values.
- Generate and verify SHA-256 manifests with `evidence_manifest.py`. It rejects symlinks and paths outside the base directory and detects missing, changed, and extra files.
- Attach `evidence_refs` and `evidence_manifest` to findings; `report_validator.py` checks existence, manifest hashes, and known secret patterns in text evidence.

See [docs/usage.md](docs/usage.md) and the [evidence management reference](.agents/skills/bughunt/references/evidence-management.md).

## Reporting workflow

Findings use the [finding template](.agents/skills/bughunt/assets/templates/finding.md): YAML-compatible frontmatter (JSON-literal values) plus Summary, Affected asset, Weakness, Preconditions, Reproduction steps, Expected result, Actual result, Security impact, Evidence, Severity, Remediation, and Limitations.

Consolidated reports use the [report template](.agents/skills/bughunt/assets/templates/vulnerability-report.md) and reference individual finding files. A draft may contain unverified candidates; a final report (`report_status: "final"` and/or `--final`) must contain only verified findings.

`report_validator.py` checks:

- required sections and matching title;
- allowed statuses/confidence/severity and timestamp ordering;
- status-specific evidence rules (`unrated` until verified, no CVSS on unverified findings);
- unverified candidates in final reports;
- referenced findings, evidence files, scope membership, and manifest hashes;
- unresolved placeholder text and known unredacted secret patterns;
- duplicate finding IDs and structural errors.

Platform-neutral submission guidance for HackerOne, Bugcrowd, and private disclosure is in the [report writing reference](.agents/skills/bughunt/references/report-writing.md). bughunt does not invent platform requirements; use the program's current form and rules.

## Tool integration

bughunt is tool-aware, not tool-dependent. It detects whether a tool exists before suggesting it, tells you to check the installed version/options, marks whether it generates network traffic, and requires active authorization for network use. Broad scanners are not run automatically; scanner output is a lead, never a finding.

Covered tools: Burp Suite, OWASP ZAP, Nmap, Nuclei, httpx, Subfinder, Amass, Katana, ffuf, curl, jq, Semgrep, Gitleaks, browser developer tools, and Python-based analysis. See the [tool integrations reference](.agents/skills/bughunt/references/tool-integrations.md) and [docs/integrations.md](docs/integrations.md).

## Safety model

- **Four modes:** `offline`, `passive`, `active-safe`, `lab`.
- **Fail closed:** missing/invalid scope, unresolved ambiguity, incomplete authorization, unacceptable operation, or out-of-window time denies active testing.
- **Stop conditions:** out-of-scope assets or redirects, unstable service, repeated errors, rate limits, unexpected sensitive data, further validation requiring someone else's private data, or unclear authorization.
- **Prohibited:** denial of service, destructive testing, persistence, malware, credential stuffing, password spraying, phishing, social engineering, unapproved account access, unauthorized data extraction, out-of-scope testing, and unapproved third-party infrastructure testing.
- **No hidden network activity** in bundled scripts. The tools make local file/console operations only; the only runtime dependency is the Python standard library.

The threat model, trust boundaries, residual risks, and non-goals are in [docs/security-model.md](docs/security-model.md).

## Fictional example

The repository includes a complete offline example under [examples/fictional-engagement/](examples/fictional-engagement/README.md). It uses reserved `.example` hostnames, invented accounts, and a fictional cross-tenant invoice read to demonstrate scope, evidence, manifest, finding, and report validation. No live target or person is represented.

Example scope excerpt:

```json
{
  "targets": {
    "domains": ["api.northwind.example"],
    "protocols": ["https"],
    "ports": [443],
    "paths": ["/v1"],
    "excluded_paths": ["/v1/admin"]
  }
}
```

See the full [engagement configuration](examples/fictional-engagement/engagement.json), [scope](examples/fictional-engagement/scope.json), [finding](examples/fictional-engagement/findings/BF-001.md), and [final report](examples/fictional-engagement/reports/report.md). All example checks run offline in the validation suite.

## Validation and tests

```bash
bash scripts/validate.sh          # structure, frontmatter, links, syntax, scripts, templates, example, tests
python3 -m unittest discover -s tests -p 'test_*.py' -v
make validate                     # same full validation through Make
```

Tests cover scope matching, wildcard/subdomain boundaries, IP/CIDR, exclusions, encoded traversal, redirects, malformed URLs, authorization modes, testing windows, HAR parsing/redaction, secret redaction, evidence hashing/verification, engagement initialization, report validation, placeholder/secret detection, and final-report gating. All tests use local fixtures and run offline.

## Supported agent environments

| Environment | Install path | Activation | Notes |
| --- | --- | --- | --- |
| OpenCode (global) | `~/.config/opencode/skills/bughunt/` | `@bughunt` in a prompt | Native OpenCode location; use `/reload` if it does not appear |
| OpenCode (project) | `<repo>/.opencode/skills/bughunt/` | `@bughunt` in a prompt | Native project location |
| OpenCode (compatibility) | `<repo>/.agents/skills/bughunt/` | `@bughunt` in a prompt | Automatically read inside this repository |
| Codex (user) | `~/.agents/skills/bughunt/` | `$bughunt` or `/skills` | Detects changes automatically, restart if needed |
| Codex (repository) | `<repo>/.agents/skills/bughunt/` | `$bughunt` | Commit for team use; no admin rights needed |
| Claude Code (user) | `~/.claude/skills/bughunt/` | `/bughunt` | Uses documented personal skill directory |
| Claude Code (project) | `<repo>/.claude/skills/bughunt/` | `/bughunt` | Uses documented project skill directory |
| Other compatible clients | Client's documented skills directory via `--dest` | Client-specific | Verify the client's actual loading convention |

## Limitations

- Regex redaction is heuristic; it cannot recognize every secret format, encoded secret, image/PDF content, or custom scheme. Manual review is mandatory.
- HAR analysis omits raw bodies by design and may leave unusual tokens in paths or unrecognized custom headers; review summaries before sharing.
- Evidence manifests prove integrity against recorded hashes, not authorship, capture truthfulness, or timestamps.
- The scope guard performs no DNS resolution and cannot detect DNS rebinding, CNAMEs, or parser differentials between components. URL normalization is conservative and may reject unusual but legitimate paths.
- Scope checking covers URLs and explicit scope fields; it does not enforce methods, rate limits, account restrictions, or program rules beyond category names. These remain researcher obligations.
- `report_validator.py` checks structure and consistency, not whether the evidence actually supports the prose; human review is required.
- No guarantee is made that a third-party tool, template set, or extension is safe. Check versions/options locally and follow program rules.
- bughunt does not provide or replace legal advice, authorization, or a bug bounty platform account.

## Documentation map

- [Architecture](docs/architecture.md)
- [Installation](docs/installation.md)
- [Usage and script reference](docs/usage.md)
- [Workflow](docs/workflow.md)
- [Security model](docs/security-model.md)
- [Integrations and agent compatibility](docs/integrations.md)
- [Customization](docs/customization.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)
- [Source index with versions and checked dates](.agents/skills/bughunt/references/source-index.md)

## License

Apache License 2.0. See [LICENSE](LICENSE). Third-party standards and documentation retain their own licenses; see the [source index](.agents/skills/bughunt/references/source-index.md).
