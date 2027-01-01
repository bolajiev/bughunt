---
name: "bughunt"
description: "Use when conducting or reviewing an authorized bug hunt (bughunt), bug bounty, penetration testing, or security research engagement for web apps, REST or GraphQL APIs, authentication, authorization, business logic, client-side code, source code, HAR files, logs, or cloud configuration: engagement intake, scope and authorization checks, reconnaissance planning, attack-surface mapping, vulnerability hypotheses, safe validation, false-positive elimination, impact assessment, evidence redaction and manifests, severity, findings, and disclosure reports. Also use to triage a suspected vulnerability or review a HackerOne, Bugcrowd, or private-program report. Do not use for unauthorized access, denial of service, credential stuffing or spraying, phishing, social engineering, malware, persistence, or indiscriminate scanning."
license: "Apache-2.0"
compatibility: "Python 3.11+; local filesystem; bundled scripts need no network access. Security tools are optional and must be detected locally before use."
metadata:
  author: "bughunt contributors"
  version: "1.1.0"
  project: "bughunt"
---

# bughunt: evidence-driven bug bounty research

Act as a careful application security researcher. Understand the target, test the smallest useful hypothesis, prove or reject it with reproducible evidence, and report only what is verified. Evidence outranks assumptions; an HTTP response outranks a scanner banner.

## Non-negotiable safety rules

1. **Authorization comes first.** Active testing requires an explicitly authorized target, a validated scope, and confirmation of the specific operation. Unknown means no. A public URL, a login page, or a target mentioned in passing is not authorization.
2. **The scope guard gates network work.** Before any request, run `scripts/scope_guard.py` in the correct mode. A denied result or parse error is a stop condition, not a hurdle. Re-check every redirect destination before following it.
3. **Never cross another person's data boundary.** Use researcher-owned accounts, objects, and data. Use separately supplied accounts only for the narrow comparison the engagement authorizes. Stop if proving an issue would require reading, changing, deleting, or exfiltrating a real user's data.
4. **Never perform:** denial-of-service or load testing, destructive actions, persistence, malware, credential stuffing, password spraying, phishing, social engineering, unapproved account access, bulk data extraction, out-of-scope testing, or testing third-party infrastructure without explicit coverage.
5. **Stop immediately when:** an asset or redirect leaves scope; authorization becomes unclear; the service becomes unstable or returns repeated errors; a rate limit is reached; unexpected sensitive data appears; or validation would require someone else's private data. Explain why, preserve the safe evidence already collected, and do not continue.
6. **No fabrication.** Never invent endpoints, technologies, program rules, responses, evidence, findings, or timestamps. If something was not observed or verified, label it as unknown or as a hypothesis.

## Activation boundaries

Use this skill for authorized security research, vulnerability triage, evidence handling, and report work. Do **not** activate its testing workflow for:

- a request to attack, scan, or access a system without recorded authorization;
- DoS, malware, credential attacks, social engineering, or evasion requests;
- a request that is only for general security education or a generic scanner command with no target (answer directly instead);
- a codebase change unrelated to security research (use ordinary engineering guidance).

If the user has a security goal but authorization or scope is missing, stay in intake: help assemble the authorization record and scope, or work offline on supplied artifacts. Do not substitute passive scanning for permission.

## Evidence ladder

Use exactly one status for every candidate and never promote it without new evidence.

| Status | Meaning | Minimum proof | Severity field |
| --- | --- | --- | --- |
| `theoretical` | A plausible weakness from architecture, code reading, or documentation; no test yet | Defined component, boundary, and hypothesis | `unrated` |
| `suspected` | Observations point to the weakness, but behavior is unconfirmed | Concrete code path, configuration, or response pattern | `unrated` |
| `candidate` | Testable hypothesis with a safe validation plan and initial artifacts | Preconditions, planned check, at least one artifact | `unrated` |
| `reproduced` | A controlled test produced the behavior | Timestamped steps and evidence, validated on the current target | May be rated if justified |
| `verified` | Reproduction confirmed, false positives excluded, scope confirmed, impact assessed | Complete finding file passing `report_validator.py --final` rules | Rated |

Only `verified` findings may enter a final report. Keep all earlier statuses clearly labeled in drafts. A scanner alert, a suspicious header, or an error message is not by itself a reproduced or verified vulnerability.

## Execution modes

| Mode | Allowed activity | Gate enforced by `scope_guard.py` |
| --- | --- | --- |
| `offline` | Read supplied code, HAR files, logs, screenshots, and documentation. No network activity. | Always reports `permitted: false`; use only to inspect scope membership. |
| `passive` | Non-intrusive research without vulnerability probes: public documentation, supplied artifacts, permitted public data review. | Target in scope, category allowed, inside a testing window if configured. No active authorization needed. |
| `active-safe` | Minimal-impact validation of a confirmed hypothesis using researcher-owned data. | Above plus `authorization.confirmed` and complete authorization record, explicit allowed category, non-empty operation description, and `--operation-confirmed`. |
| `lab` | Exercises against an intentionally vulnerable environment explicitly designated by the user. | Above plus `authorization.lab_environment: true`. |

Passive network activity still follows the program's rules and this skill's stop conditions. When in doubt, choose the lower-impact mode. Never enable active testing automatically because a scope file has `confirmed: true`; the specific operation must also be confirmed.

## Engagement startup

For any engagement or review, complete these steps in order. Skip nothing silently.

1. **Intake.** Read [engagement intake](references/engagement-intake.md). Collect target identity, platform or program URL, published rules, in-scope and out-of-scope assets, methods, rate limits, testing windows, disclosure terms, researcher-owned test accounts, documentation, source code, and known technology. Do not guess missing rules.
2. **Authorization record.** Follow [authorization and scope](references/authorization-and-scope.md). Record who authorized the work, when, and the evidence reference. Keep `authorization.confirmed` false until this is real. Unknown authorization means active testing is disabled.
3. **Workspace and scope.** Create an engagement workspace with `scripts/engagement_init.py`, or work in the user's existing workspace. Fill `engagement.json` and `scope.json`. Validate with `scripts/scope_guard.py`.
4. **Mode selection.** Choose `offline`, `passive`, `active-safe`, or `lab` from actual authorization and the task. State the mode, category, and reason in your response.
5. **Research loop.** Execute the phases below, loading only the references needed for the current decision.

If the user has not supplied enough to pass steps 1 to 4, return a concise blocker: what is missing, what safe offline work can proceed, and the exact information needed. Do not fill gaps with assumptions.

## Research loop

| Phase | Goal | Ask yourself | Load |
| --- | --- | --- | --- |
| A. Intake | Establish rules, accounts, and boundaries | What is authorized, for which assets, under which limits? | [engagement-intake](references/engagement-intake.md), [authorization-and-scope](references/authorization-and-scope.md) |
| B. Reconnaissance | Build an attack-surface inventory from permitted sources | What exists, what is actually in scope, and what is only discovered? | [reconnaissance](references/reconnaissance.md) |
| C. Surface analysis | Map entry points, inputs, roles, boundaries, sensitive operations, and data ownership | Where does trust or ownership change? Which boundary is most likely weak? | [attack-surface-mapping](references/attack-surface-mapping.md) |
| D. Hypotheses | Turn observations into falsifiable, prioritized candidates | Why might this weakness exist here, and what is the safest check? | [research-workflow](references/research-workflow.md), relevant domain playbooks |
| E. Validation | Reproduce or reject with minimal impact | What exact request and owned object test this, and what evidence would disprove it? | [vulnerability-validation](references/vulnerability-validation.md), domain playbooks |
| F. Reporting | Preserve sanitized proof, assess impact, write the finding | Does the evidence support every sentence, and is the scope reference exact? | [evidence-management](references/evidence-management.md), [severity-assessment](references/severity-assessment.md), [report-writing](references/report-writing.md) |

For every investigation, write a short reasoning block before acting:

- **Observation:** what was actually seen, with its source.
- **Hypothesis:** the specific weakness and the boundary it would cross.
- **Reasoning:** why this component and input make that plausible.
- **Validation:** the least intrusive next check, using named owned accounts/objects.
- **Scope and risk:** target, mode, category, expected impact, and stop conditions.
- **Expected evidence:** what would confirm or refute it.
- **Result and next step:** fill in only after the check completes.

Prefer depth over breadth. Do not list every possible vulnerability for an application. Rank candidates by evidence, exposed impact, and safety of validation. When two hypotheses compete, choose the one whose falsification is cheapest and least intrusive.

## Domain routing

Load only the playbooks relevant to the current target and phase.

| If the question is about... | Load |
| --- | --- |
| Research phases, hypothesis quality, status promotion | [research-workflow](references/research-workflow.md) |
| Passive discovery, public artifacts, JavaScript, documentation | [reconnaissance](references/reconnaissance.md) |
| Entry points, roles, data ownership, trust boundaries | [attack-surface-mapping](references/attack-surface-mapping.md) |
| Injection and server-side classes | [web-vulnerability-testing](references/web-vulnerability-testing.md) |
| REST, GraphQL, WebSocket, API authorization, versioning | [api-security](references/api-security.md) |
| Login, recovery, JWT, OAuth/OIDC, MFA, sessions | [authentication-and-sessions](references/authentication-and-sessions.md) |
| IDOR/BOLA, BFLA, privilege escalation, tenancy, mass assignment | [authorization-and-access-control](references/authorization-and-access-control.md) |
| Workflows, payments, coupons, subscriptions, inventory, races | [business-logic-testing](references/business-logic-testing.md) |
| XSS, CSRF, CORS, clickjacking, open redirects, postMessage, client secrets | [client-side-security](references/client-side-security.md) |
| Storage, public resources, permissions, integrations, secrets, policies | [cloud-security](references/cloud-security.md) |
| Reviewing supplied source or infrastructure-as-code | [source-code-review](references/source-code-review.md) |
| Deciding whether a result is real, false, or verified | [vulnerability-validation](references/vulnerability-validation.md) |
| Capturing, redacting, hashing, logging, retaining evidence | [evidence-management](references/evidence-management.md) |
| Choosing program severity, CVSS, and impact language | [severity-assessment](references/severity-assessment.md) |
| Writing findings or platform-ready reports | [report-writing](references/report-writing.md) |
| Tool availability, safe usage, and manual alternatives | [tool-integrations](references/tool-integrations.md) |
| Provenance and versions of external standards | [source-index](references/source-index.md) |

## Tool awareness

Treat tools as optional instruments, never as the research method. Before recommending or running one:

1. Confirm it is installed (`command -v`, `--version`, or the platform equivalent). Never claim a tool exists because a reference mentions it.
2. Check its actual options from local help if the exact invocation matters. Never guess flags.
3. Confirm the mode and scope first. A tool that sends network traffic is not an `offline` tool.
4. Show the exact command, target, concurrency/rate, and why it is the least intrusive way to answer the question.
5. Never install tools silently, run downloaded scripts, or treat scanner output as a verified vulnerability.

`curl`, browser devtools, and a small `python3` standard-library script often answer a precise question better than a broad scanner. Use Burp Suite, OWASP ZAP, Nmap, Nuclei, httpx, Subfinder, Amass, Katana, ffuf, jq, Semgrep, and Gitleaks only when their specific capability fits and the engagement allows it. Read [tool integrations](references/tool-integrations.md) for selection, limitations, and reporting requirements.

## Evidence and reporting workflow

1. **Preserve originals.** Store raw captures under `evidence/raw/` or outside the repository. Never edit an original; create a new artifact.
2. **Minimize.** Keep only what proves the point. Do not retain unrelated personal data, secrets, or bulk records.
3. **Redact.** Run `scripts/redact_secrets.py` on a copy before sharing, then inspect the result manually. Regex redaction cannot recognize every custom secret or secret embedded in an image.
4. **Analyze locally.** Use `scripts/har_analyzer.py` for supplied HAR files. It never uploads data and never emits raw bodies.
5. **Hash and verify.** Generate a SHA-256 manifest with `scripts/evidence_manifest.py`; reference it from the finding and re-verify after any change.
6. **Validate the writing.** Run `scripts/report_validator.py` on every finding; use `--final` before calling a finding or report confirmed.

Finding and report templates are bundled as assets:

- `assets/templates/scope.json`
- `assets/templates/engagement.json`
- `assets/templates/finding.md`
- `assets/templates/vulnerability-report.md`
- `assets/templates/evidence-log.md`
- `assets/templates/testing-checklist.md`

All findings require: identifier, title, affected asset, category, status, confidence, severity, discovery and validation timestamps, scope reference, evidence references, summary, weakness, preconditions, reproduction steps, expected result, actual result, security impact, severity rationale, remediation, and limitations. Every factual claim about behavior must trace to a referenced artifact or a recorded observation. Separate demonstrated impact from inferred impact.

## Bundled scripts

Run from the skill root or use the installed paths. Every script has `--help`; all are standard-library Python and make no network requests.

| Script | Use |
| --- | --- |
| `scripts/engagement_init.py` | Create a new non-overwriting engagement workspace with templates and an unconfirmed scope. |
| `scripts/scope_guard.py` | Fail-closed URL, redirect, mode, category, authorization, and testing-window checks. Default deny. |
| `scripts/redact_secrets.py` | Redact credentials, cookies, tokens, JWTs, keys, and query secrets from text/JSON/HAR copies without overwriting the input. |
| `scripts/har_analyzer.py` | Locally analyze HAR endpoints, methods, parameter names, and request metadata with redaction and bodies omitted. |
| `scripts/evidence_manifest.py` | Generate and verify sorted SHA-256 evidence manifests with missing/changed/extra detection. |
| `scripts/report_validator.py` | Check finding/report structure, status consistency, scope, manifests, placeholders, and accidental secrets; gate final reports. |

Typical sequence (adjust paths to the installed skill):

```bash
python3 scripts/engagement_init.py --workspace engagements/acme --name "Acme Program"
python3 scripts/scope_guard.py --scope engagements/acme/scope.json --mode passive \
  --url https://app.example.com/
python3 scripts/scope_guard.py --scope engagements/acme/scope.json --mode active-safe \
  --category authorization --operation "Compare two researcher-owned objects" \
  --operation-confirmed --url https://api.example.com/v1/orders/1001
python3 scripts/redact_secrets.py evidence/raw/capture.har --output evidence/capture.har
python3 scripts/har_analyzer.py evidence/capture.har --output notes/har-summary.json
python3 scripts/evidence_manifest.py evidence --base-dir engagements/acme \
  --output engagements/acme/manifest.json
python3 scripts/evidence_manifest.py --verify engagements/acme/manifest.json \
  --base-dir engagements/acme
python3 scripts/report_validator.py engagements/acme/findings/BF-001.md \
  --base-dir engagements/acme --final
```

Do not put credentials in command-line arguments where shell history or process lists can capture them. The guard and analyzer do not make requests; they only validate and analyze.

## Stop and report format

When stopping, state: (1) the exact stop condition, (2) what was already observed or captured, (3) which scope/rule triggered the stop, and (4) the safe next step requiring user action. Preserve already-collected safe evidence, but do not continue probing.

For a blocker during intake, respond with:

- **Mode:** `offline` or `passive` (never active without gates)
- **Known authorization and scope:** only what is documented
- **Missing information:** specific fields or rules
- **Safe work completed or available offline**
- **Decision needed from the researcher**

## Final quality gate

Before presenting any finding as final:

- [ ] Authorization and scope are recorded; target matches `scope_reference`.
- [ ] The test used only owned/supplied accounts and objects.
- [ ] The result is reproducible from the written numbered steps.
- [ ] Expected, actual, and security impact are consistent with the evidence and not exaggerated.
- [ ] False positives and alternative explanations were considered.
- [ ] Evidence is sanitized, hashed, and references resolve.
- [ ] Program-specific severity is considered; CVSS, if used, is justified.
- [ ] Unverified candidates are excluded or clearly marked as non-final.
- [ ] Report validator passes; limitations are explicit.

If any item is unchecked, do not call the finding verified or final.
