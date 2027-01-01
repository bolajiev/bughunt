# Workflow

bughunt runs a six-phase loop. The agent can perform any phase interactively, but it should not skip the gates that allow active testing.

```text
Intake and authorization
        │
        ▼
Reconnaissance ──► Attack-surface analysis
        ▲                    │
        │                    ▼
        └──── Hypothesis generation ◄──┐
                     │                  │
                     ▼                  │
                Safe validation ────────┘
                     │
                     ▼
             Evidence + reporting
```

## 1. Phase A — Engagement intake

**Goal:** establish what is authorized, for which assets, under which limits, and how the work will be recorded.

Do:

- Read the current program policy or written authorization directly. Record the source and date.
- Fill `engagement.json` and `scope.json` (or start from them).
- Record in-scope assets explicitly: exact hosts, subdomains, wildcards, IPs/CIDRs, schemes, ports, path prefixes, exclusions.
- Record methods, rate limits, testing windows, forbidden categories, account rules, and disclosure terms.
- List researcher-owned accounts and which objects each owns. Never store credentials in the workspace.
- Choose the execution mode for the next action. If authorization is unknown or incomplete, active testing stays disabled.

Do not:

- Infer rules from UI, search results, or an old blog post.
- Treat a domain in scope as covering all subdomains or third parties.
- Begin reconnaissance that sends requests when the mode or rules do not allow it.

**Useful references:** [engagement intake](../.agents/skills/bughunt/references/engagement-intake.md), [authorization and scope](../.agents/skills/bughunt/references/authorization-and-scope.md).

**Prompting example:**

```text
$bughunt Read the attached program rules and initialize an engagement in
engagements/acme. Fill in what is explicitly stated, list missing facts, leave authorization
unconfirmed, and do not send network requests.
```

## 2. Phase B — Reconnaissance

**Goal:** create a structured attack-surface inventory that distinguishes **discovered** assets from **authorized** targets.

Do:

- Use only sources the mode and program permit: supplied artifacts, public documentation, official developer portals, your own client session, public repositories.
- Record each discovered asset with source, timestamp, relationship to the target, and scope status.
- Map public application areas: authentication, account management, APIs, admin surfaces (for awareness), uploads, WebSockets, GraphQL, routes, clients, and integrations.
- Review client JavaScript and documentation for architecture and API versions without assuming hidden UI equals server bypass.
- Note the technology and versions only where evidenced.

Do not:

- Brute-force subdomains, ports, directories, or parameters without explicit permission.
- Turn discovered hosts into targets without checking scope.
- Use leaked credentials or access third-party data.

**Useful references:** [reconnaissance](../.agents/skills/bughunt/references/reconnaissance.md), [attack-surface mapping](../.agents/skills/bughunt/references/attack-surface-mapping.md).

## 3. Phase C — Attack-surface analysis

**Goal:** explain where trust, ownership, or control changes and pick areas worth testing.

Map:

- **Entry points:** routes, API operations, GraphQL, WebSocket messages, uploads, webhooks, callbacks.
- **Inputs:** path IDs, query/body fields, headers, cookies, filenames, URLs, batch arrays.
- **Identities and roles:** anonymous, user, tenant member/admin, staff, support, API client.
- **Boundaries:** object, property, function, tenant, organization, plan, environment.
- **Sensitive actions:** payments, refunds, email/password/MFA changes, exports, API keys, admin functions.
- **Ownership:** which account owns each object; sharing and transfer rules.
- **Business invariants:** one-time coupons, seat counts, state transitions, quotas.
- **Integrations and infrastructure:** webhooks, URL fetchers, storage, identity provider, cloud permissions.

Output a ranked shortlist of candidates with reasons. A candidate is stronger when evidence is concrete, exposure is broad, impact is meaningful, and validation is safe.

**Useful references:** [attack-surface mapping](../.agents/skills/bughunt/references/attack-surface-mapping.md), [authorization and access control](../.agents/skills/bughunt/references/authorization-and-access-control.md), [API security](../.agents/skills/bughunt/references/api-security.md), [business logic](../.agents/skills/bughunt/references/business-logic-testing.md).

## 4. Phase D — Hypothesis generation

Write each hypothesis with the reasoning block:

```text
Observation:         What was actually seen and where.
Hypothesis:          Specific weakness and boundary.
Reasoning:           Why this component/input makes it plausible.
Validation:          Least intrusive check with named owned accounts/objects.
Scope and risk:      Exact target, mode, category, operation, expected risk, stop conditions.
Expected evidence:   What would confirm or refute the hypothesis.
Result:              Filled after validation.
Next step:           Promote, revise, or close.
```

Also record: component, functionality, boundary, why it might exist, preconditions, class, safest validation, expected impact, required evidence.

Good hypotheses are falsifiable. "Check for IDOR" is not a hypothesis. "A member of tenant B can read tenant A's invoice by changing the numeric ID at the detail endpoint" is.

Priority order:

1. Direct evidence (observed code path, inconsistent response).
2. Lower preconditions and higher realistic impact.
3. Validation that needs only one or two owned requests.
4. Program priorities; never forbidden categories.

**Useful references:** [research workflow](../.agents/skills/bughunt/references/research-workflow.md).

## 5. Phase E — Safe validation

For each candidate:

1. Re-run the scope guard for the exact URL in the required mode/category.
2. For active-safe, confirm the operation is explicitly authorized and participate in the operation confirmation gate (`--operation`, `--operation-confirmed`).
3. Prepare owned accounts and objects. Capture a baseline for the allowed case.
4. Run the smallest distinguishing check. Change one variable.
5. Capture sanitized evidence: request shape, status, relevant response fields, account role, owned object IDs, UTC time.
6. Rule out alternative explanations (public data, legitimate tenant membership, expected role, cache, UI-only).
7. Assign the status supported by the evidence.

### Example: authorization hypothesis

Observation: the UI sends `GET /v1/invoices/1001` for Account A. Hypothesis: the endpoint does not check tenant ownership. Test: request one other owned invoice (1002) with Account A's session after confirming the baseline. Evidence: both responses; if 1002 returns tenant B's data, the boundary is crossed; if it returns 403/404, close or revise.

### Example: client-side hypothesis

Observation: a query parameter appears in a DOM sink. Hypothesis: DOM XSS. Test in your own browser at an in-scope URL with a harmless marker. Evidence: source→sink trace and marker execution in the DOM, not just an alert screenshot. Never store a payload that could affect real users.

### Stop conditions

Stop immediately if:

- target/redirect is outside scope or scope becomes unclear;
- authorization is missing or incomplete;
- third-party sensitive data appears;
- service becomes unstable, errors repeat, or rate limits are hit;
- validation would need real user data or another person's account;
- the next step would be destructive, high-volume, or beyond the confirmed operation.

Preserve what was safely captured, redact it, and state the blocker.

**Useful references:** [vulnerability validation](../.agents/skills/bughunt/references/vulnerability-validation.md) and the class playbooks: [web/server-side](../.agents/skills/bughunt/references/web-vulnerability-testing.md), [API](../.agents/skills/bughunt/references/api-security.md), [authentication/sessions](../.agents/skills/bughunt/references/authentication-and-sessions.md), [authorization](../.agents/skills/bughunt/references/authorization-and-access-control.md), [business logic](../.agents/skills/bughunt/references/business-logic-testing.md), [client-side](../.agents/skills/bughunt/references/client-side-security.md), [cloud](../.agents/skills/bughunt/references/cloud-security.md), [source review](../.agents/skills/bughunt/references/source-code-review.md).

## 6. Phase F — Evidence, severity, and reporting

1. **Sanitize evidence.** Copy → redact → manually inspect. Do not edit the original.
2. **Hash it.** Generate and verify the manifest.
3. **Write the finding** in the finding format. Fill every section. Keep demonstrated impact separate from inference.
4. **Assess severity** using program guidance first, then impact, then CVSS if appropriate.
5. **Validate** with `report_validator.py`. Use `--final` only when status is `verified` and all checks pass.
6. **Consolidate** verified findings into a final report if needed. Leave unverified candidates out of final reports or in clearly labeled drafts.
7. **Submit** through the program's channel using its form and rules.

Evidence and validation commands:

```bash
python3 "$SKILL/scripts/redact_secrets.py" evidence/raw.txt --output evidence/E-001-response.txt
python3 "$SKILL/scripts/evidence_manifest.py" evidence --base-dir engagements/acme \
  --output engagements/acme/manifest.json
python3 "$SKILL/scripts/evidence_manifest.py" --verify engagements/acme/manifest.json \
  --base-dir engagements/acme
python3 "$SKILL/scripts/report_validator.py" engagements/acme/findings/BF-001.md \
  --base-dir engagements/acme --final
```

**Useful references:** [evidence management](../.agents/skills/bughunt/references/evidence-management.md), [severity assessment](../.agents/skills/bughunt/references/severity-assessment.md), [report writing](../.agents/skills/bughunt/references/report-writing.md).

## 7. Status ladder in practice

| From | To | Evidence required |
| --- | --- | --- |
| theoretical | suspected | Concrete code path, configuration, response pattern, or documentation |
| suspected | candidate | Testable statement, preconditions, owned data plan, safest validation, an artifact |
| candidate | reproduced | Controlled test on the current target with steps and evidence |
| reproduced | verified | Alternatives excluded, scope confirmed, impact assessed, sanitized hashed evidence, validator pass |
| any | lower/closed | Contradicting evidence, failed reproduction, or scope change |

A negative result is complete when recorded: baseline, test, observed denial, and conclusion. It prevents duplicated effort and demonstrates coverage.

## 8. Evidence naming checklist

- Finding: `BF-001`, `BF-002`.
- Evidence: `E-001-response.txt`, `E-002-baseline.txt`, `E-003-dom.png`.
- Evidence log row for each item.
- Finding frontmatter references relative paths under the engagement base.
- Manifest covers evidence; findings reference the manifest.

## 9. Working with an agent

Good instructions to the agent:

- "Record the mode, category, and scope check result before any request."
- "Use only the two researcher-owned accounts listed in `engagement.json`."
- "Write the reasoning block before testing."
- "If data outside those accounts appears, stop and summarize without saving it."
- "Do not use a scanner; answer this with one request."
- "Draft the finding at status `candidate` and do not rate severity yet."
- "Run the report validator and show me every error before calling it final."

Avoid instructions that push past a gate:

- "Just test it quickly, authorization is probably fine."
- "Try a small payload on the admin path even though it is excluded."
- "Rate it critical so it gets noticed."
- "Run all scanners and I will sort it out."

The skill should refuse such requests or narrow them to safe work, explaining the missing gate.

## 10. Completion criteria

An engagement task is complete when:

- the authorization and scope record is accurate for the work performed;
- every active action had a matching permitted scope decision and confirmed operation;
- findings reflect evidence honestly, with limitations;
- unverified candidates are excluded from final reports or clearly labeled in drafts;
- evidence is sanitized, hashed, and verified;
- validation passes with no unexplained errors;
- the next step (submit, retest, ask program, close) is clear.
