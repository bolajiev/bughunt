# Integrations

bughunt integrates at three levels: agent clients that load the skill, optional security tools the researcher chooses to run, and bug bounty or disclosure platforms that receive reports. None of these integrations requires a paid API or bundled service.

## 1. Agent clients

### OpenCode

OpenCode V2 discovers skills automatically from:

- global native: `~/.config/opencode/skills/<skill-id>/SKILL.md` or `skills/<skill-id>.md`
- project native: `.opencode/skills/<skill-id>/SKILL.md`
- global compatibility: `~/.claude/skills`, `~/.agents/skills`
- project compatibility: `.claude/skills`, `.agents/skills`

The **directory name is the skill ID**. `bughunt/SKILL.md` has ID `bughunt`; the frontmatter `name` is only the display label. OpenCode lists the skill by ID, name, and description and loads it through its `skill` tool or when the researcher mentions `@bughunt` in a prompt.

bughunt support:

- `--opencode-user` → `~/.config/opencode/skills/bughunt/` (global for every OpenCode project)
- `--opencode-repo <repo>` → `<repo>/.opencode/skills/bughunt/` (project native)
- Inside this repository, OpenCode already discovers `.agents/skills/bughunt` through project compatibility.
- Explicit prompt activation: `@bughunt`.
- OpenCode watches config and reloads skills; if a skill does not appear, use `/reload`.

No `opencode.json` change is required for the documented install paths. Add an explicit `skills` array only if you keep the skill in a different local directory or an HTTP catalog. The `agents/openai.yaml` metadata file is specific to Codex and is ignored by OpenCode. Bughunt does not set `opencode/autoinvoke: false`, so OpenCode may also load it automatically when the description matches.

### Codex

Codex is a first-class target. Current Codex documentation describes:

- repository skills under `.agents/skills/` (scanned from the working directory up to the repository root),
- user skills under `$HOME/.agents/skills/`,
- admin skills under `/etc/codex/skills/`,
- optional `agents/openai.yaml` next to `SKILL.md` for display metadata and invocation policy.

bughunt uses:

- `--codex-user` → `~/.agents/skills/bughunt/`
- `--codex-repo <repo>` → `<repo>/.agents/skills/bughunt/`
- explicit activation with `$bughunt` or `/skills`.

Codex CLI 0.176.0 and later omit skill descriptions from the initial model list by default. Explicit invocation is therefore documented first. Codex detects skill file changes automatically in current versions; restart if the skill does not appear.

`agents/openai.yaml` uses only fields documented for the optional metadata file:

```yaml
interface:
  display_name: "bughunt"
  short_description: "Evidence-driven bug bounty research with authorization gates"
  brand_color: "#0F766E"
  default_prompt: "Use $bughunt to initialize an authorized engagement, validate scope, and plan the next evidence-driven test."
policy:
  allow_implicit_invocation: true
```

No MCP servers, icons, or unsupported fields are declared. `allow_implicit_invocation: true` permits the client to select the skill when the task matches; set it to `false` in a local copy if you want manual invocation only.

### Claude Code

Claude Code follows the Agent Skills standard and documents:

- personal skills at `~/.claude/skills/<skill-name>/SKILL.md`,
- project skills at `.claude/skills/<skill-name>/SKILL.md`,
- explicit invocation with `/<skill-name>`.

Install with `--claude-user` or `--claude-repo <repo>`, then invoke `/bughunt`. bughunt does not use Claude-specific frontmatter extensions; the same portable `SKILL.md` works.

### Other Agent Skills-compatible clients

The open format requires a directory containing `SKILL.md` with `name` and `description`; scripts, references, and assets are optional conventions. Use `--dest` with the exact skill directory documented by your client. Verify:

1. The client reads `SKILL.md` from that directory.
2. It can resolve relative links to `references/`, `scripts/`, and `assets/`.
3. It permits local file tools for reading templates, writing engagement files, and running Python scripts.
4. Its own invocation syntax and restart behavior.

Do not assume a client reads `.agents/skills` unless its documentation says so.

## 2. Local runtime and script integration

The bundled scripts are standard-library Python with stable CLIs, so they can be used by agents, shell users, CI jobs, or wrapper scripts.

```text
engagement_init.py  ──► workspace and templates
scope_guard.py      ──► exit 0 permitted / 1 denied / 2 error
redact_secrets.py   ──► sanitized copy
har_analyzer.py     ──► endpoint and parameter metadata
evidence_manifest.py──► SHA-256 manifest, verification
report_validator.py ──► validation status and detailed errors
```

All are offline. A calling script must treat nonzero exit codes as denials or failures, not retry until something passes. The scope guard and report validator also expose functions for local Python use (`ScopePolicy`, `validate_document`).

### CI integration

A repository can run validation without network access:

```bash
bash scripts/validate.sh
python3 -m unittest discover -s tests -p 'test_*.py'
```

For an engagement repository, a pre-submission job can run:

```bash
python3 <skill>/scripts/evidence_manifest.py --verify <engagement>/manifest.json --base-dir <engagement>
python3 <skill>/scripts/report_validator.py <engagement>/reports/report.md --base-dir <engagement> --final
```

Do not run active security tests from CI by default. The bundled validator and manifest checks are safe; network testing requires explicit human authorization and gating.

## 3. Tool integrations

bughunt does not bundle or invoke third-party tools automatically. The agent-facing [tool integrations reference](../.agents/skills/bughunt/references/tool-integrations.md) documents, for each tool: purpose, when to use, input, output, network traffic, authorization requirements, limitations, and safe operation.

| Tool | Role in a bughunt workflow | Network activity |
| --- | --- | --- |
| Burp Suite | Manual intercept/replay/comparison, scoped testing | Yes |
| OWASP ZAP | Proxy, passive review, authorized active testing | Yes |
| Nmap | Authorized host/port/service discovery or lab work | Yes, intrusive |
| Nuclei | Reviewed template checks only when explicitly allowed | Yes |
| httpx (ProjectDiscovery) | Probe an authorized host list | Yes |
| Subfinder | Passive subdomain discovery; results are leads | Third-party public sources |
| Amass | Passive/active surface mapping; active modes need explicit permission | Yes |
| Katana | Crawling authorized seeds when permitted | Yes |
| ffuf | Content/parameter fuzzing with strict scope and rates | Yes, high volume |
| curl | Single precise HTTP request | Yes |
| jq | Local JSON extraction | No |
| Semgrep | Static review with local rules | Optional registry/telemetry if configured |
| Gitleaks | Local secret scanning | No for local detection modes |
| Browser devtools | Observe and verify real client behavior | Follows browser activity |
| Python 3 | Custom local analysis or controlled request scripts | Only if your script sends requests |

### Tool rules

1. Detect availability and version locally before suggesting a tool.
2. Check installed options with `--help`; do not assume flags from another version.
3. A network-capable tool is allowed only after the scope guard permits the exact target and operation.
4. Never install tools silently or run untrusted templates/scripts.
5. Scanner output is a lead; validate manually.
6. Set conservative concurrency/rate; stop on throttling, errors, or instability.
7. Redact tool output before storing it in shareable evidence.

## 4. Platform integration

bughunt produces platform-neutral finding and report files. It does not have direct write access to HackerOne, Bugcrowd, or private programs and does not invent platform-specific requirements.

| Destination | Practical mapping |
| --- | --- |
| HackerOne-style report | Use the platform's title/summary/reproduction/impact fields; attach or paste the validated finding content; select the weakness that matches the demonstrated defect |
| Bugcrowd-style report | Choose the target asset and the VRT/category that fits the root cause; provide reproduction steps and sanitized artifacts; follow program severity guidance |
| Private disclosure/email | Send a concise cover note with report ID, engagement reference, title, severity per the agreed scale, and a short impact summary; attach the report through the agreed secure channel |
| Consolidated PDF/Markdown | Use the report template, reference only validated findings, export after validation passes |

Platform and program rules can change. Check the actual submission form and program policy; do not copy a template field from this project if it conflicts with the destination.

## 5. Agent workflow integration examples

### With a browser and curl

- Browser devtools captures a baseline and evidence for a client-side or API question.
- `scope_guard.py` validates the exact request URL.
- One `curl` request verifies the server behavior.
- `redact_secrets.py` sanitizes the copied response.
- `evidence_manifest.py` hashes evidence; `report_validator.py` validates the finding.

### With Burp Suite

- Use Burp Repeater to compare an owned object baseline and one boundary-crossing request.
- Save only the relevant redacted request/response; export to `evidence/` through the redactor.
- Do not run the scanner or Intruder without explicit authorization and rate limits.

### With a static codebase

- `offline` mode only.
- Use Semgrep with local rules and manual tracing; `gitleaks` for local secret candidates (never validate them).
- Findings derived only from code remain `suspected` or `candidate` unless runtime behavior is validated or the published artifact itself is the subject.

### With a HAR supplied by a client

- `har_analyzer.py` produces metadata without bodies; `redact_secrets.py` creates a safer copy if the HAR itself must be retained.
- Review output for unusual tokens in paths or unrecognized fields before sharing.

## 6. What is not integrated

- No cloud APIs, LLM APIs, databases, or external storage.
- No automatic submission to bug bounty platforms.
- No auto-installation or background update service.
- No automatic network reconnaissance or vulnerability scanning.
- No hidden telemetry.
