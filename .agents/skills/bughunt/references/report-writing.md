# Report writing

A report should let a busy triager reproduce the issue, believe the impact, and fix the defect without guessing. Write for the person who has the code and the least patience: exact, concise, and evidence-linked.

## 1. Non-negotiables

- Report **verified** findings in a final report. Keep candidates out or clearly marked in a draft.
- Every behavioral claim must map to a numbered step and evidence reference.
- Separate demonstrated impact from inferred impact.
- Never include live secrets, session cookies, another person's data, or bulk customer records.
- Describe what the program needs; do not invent platform-specific fields or severity rules.
- Use the program's language, asset names, and report destination. When in doubt, ask.

## 2. Finding structure

Use `assets/templates/finding.md`. Required sections, in order:

1. **Title** — specific and descriptive: object, boundary, and consequence. Good: "Cross-tenant invoice read via numeric invoice ID at `/v1/invoices/{id}`." Weak: "IDOR :)" or "Critical bug in API."
2. **Summary** — two or three sentences: who can do what to which component, and why it matters. No filler.
3. **Affected asset** — exact in-scope URL, API operation, source path, or configuration identifier.
4. **Weakness** — the underlying technical defect and the security boundary crossed. Name the missing check or invariant; do not merely restate the symptom.
5. **Preconditions** — roles, accounts, tenant membership, objects, configuration, feature flags, timing.
6. **Reproduction steps** — numbered, minimal, deterministic. Use own accounts/objects and redacted values. Mention setup, requests, and where to observe the result.
7. **Expected result** — what should happen and why (documented policy, role matrix, apparent intent).
8. **Actual result** — what happened, tied to evidence. Include HTTP status and relevant fields, not entire responses.
9. **Security impact** — demonstrated consequences first; inferred consequences clearly labeled; who is affected.
10. **Evidence** — list of sanitized artifacts with IDs and what each proves; hashes are in the manifest or listed explicitly.
11. **Severity** — program classification first, then rationale, then CVSS if appropriate. See [severity assessment](severity-assessment.md).
12. **Remediation** — practical fix at the right layer, plus defense in depth where helpful. Avoid vague "sanitize input."
13. **Limitations** — what was not tested, what remains uncertain, and environmental assumptions.

The frontmatter carries machine-validated fields: `record_type`, `finding_id`, `title`, `target`, `category`, `status`, `confidence`, `severity`, `discovered_at`, `validated_at`, `scope_reference`, `evidence_refs`, optional `evidence_manifest`, optional `cvss`. Values are JSON literals (quoted strings, arrays, null), which keeps the frontmatter valid YAML without extra dependencies.

## 3. Writing style

- Lead with the fact. Avoid "It is interesting to note that..." and dramatic language.
- Use active voice: "The API returns the other tenant's invoice" rather than "an invoice was able to be returned."
- Prefer concrete numbers and names: status codes, field names, endpoint paths, role names, owned object IDs.
- Keep sentences short. A triager skimming should still get the point.
- Define acronyms that are not universal in the program's context.
- Do not pad with generic vulnerability explanations. Link the defect to this component.
- Do not include raw exploit payload dumps. Use the minimal input that proves the behavior.
- Avoid emojis, jokes, and blame. Do not disparage developers or the program.

### Title patterns

- `Cross-tenant <object> read via <parameter> at <endpoint>`
- `Missing function authorization lets <role> invoke <function>`
- `Stored script execution in <field> rendered in <viewer role> view`
- `<Role> can change <protected property> through <endpoint>`
- `Single-use <token> can be redeemed twice via concurrent <action>`
- `<Public artifact> exposes <privileged credential type>`

Avoid titles that claim unverified consequences ("Full account takeover", "Mass data breach") or that only name a category ("CSRF", "SSRF").

## 4. Reproduction steps

Good steps:

```markdown
1. Sign in as Account A (owner of tenant A) and open invoice `INV-A-1001`.
   Its identifier is `1001`; the response includes `tenant_id` A and amount `42.00`.
2. Sign in as Account B (member of tenant B) in a separate browser profile.
3. Send `GET /v1/invoices/1001` using Account B's session and no other changes.
4. Observe HTTP 200 with the body shown in evidence E-001: `tenant_id` A, amount `42.00`.
   For comparison, `GET /v1/invoices/1002` returns Account B's own invoice.
```

Avoid:

- "Use Burp to intercept and change the ID" without stating what to change or observe.
- Steps that skip login, object setup, or the exact endpoint.
- Steps requiring real user objects.
- A 40-request sequence when the baseline plus one request proves the point.

If an issue is timing-dependent, state the timing, number of attempts, and rate limit, and provide the request IDs. If flaky, say so.

## 5. Evidence presentation

- Assign human-readable evidence IDs (`E-001`) and map them to files.
- Quote only the relevant request/response lines. Redact tokens, cookies, personal data.
- In the Evidence section, say what each artifact proves: "E-001 shows Account B receiving Account A's invoice fields; E-002 shows the ownership fields in the UI."
- Screenshots should be cropped and annotated with arrows/boxes sparingly.
- For XSS, include the execution context/DOM proof, not just a dialog.
- For SSRF, include the controlled listener log and correlating timestamp/unique path.
- For authorization findings, include both sides of the comparison: own object baseline and cross-boundary result.
- Hashes may be summarized in the finding text or left in the verified manifest; the frontmatter `evidence_manifest` is machine-checked.

## 6. Impact and limitations

Write demonstrated impact first:

> "Account B, a normal member of tenant B, read the invoice ID, amount, status, and billing email of Account A's invoice 1001. Account B could not list other invoices and write requests were not attempted."

Then inferred impact, if useful:

> "If the same lookup is used by the update endpoint (not tested), another tenant's invoice status could potentially be modified."

Then limitations:

> "Only two researcher-owned tenants were used. Bulk access, enumeration feasibility, and audit-log behavior were not tested. Results were reproduced twice on 2026-01-01."

Limitations do not weaken a strong finding; they make it credible and tell the triager exactly what remains.

## 7. Remediation

Make the fix specific and actionable:

- Name the layer: authorization policy/data query, input validation, serializer, template encoding, session store, cloud policy.
- State the invariant: "Authorize every invoice lookup against the caller's authenticated tenant inside the data-access query."
- Add defense in depth where genuinely useful: tests for role matrix, deny-by-default route policy, audit logging, rate limits.
- Avoid prescribing a single fragile string filter or blaming the client.
- For complex findings, suggest a validation test the developer can add.

## 8. Platform-neutral submission notes

Programs receive reports through different systems. Use the program's own template and rules when provided. The following are practical mappings, not universal requirements.

### HackerOne-style reports

Commonly structured around Title, Summary, Steps to Reproduce, Impact, and supporting attachments. Some programs use custom weakness fields, severity selectors, or a vulnerability rating taxonomy. Use the platform's current field labels, pick the weakness that matches the demonstrated defect, and put the full finding content in the report body if there is no attachment field. Do not claim a platform-specific CVSS score unless the program asks for one.

### Bugcrowd-style reports

Commonly include a title, target/asset selection, category or weakness, severity (often VRT-based), description, reproduction steps, and supporting evidence. Some programs require a specific VRT category or ask for a proof of concept. Select the category that fits the root cause rather than the symptom. If the program's submission form asks different questions, answer those and attach the full finding.

### Private disclosure or email

When there is no platform, send a concise cover note with report ID, engagement reference, finding title, severity per the agreed scale, a one-paragraph impact summary, and the report attachment or encrypted link. Follow any encryption, contact, or embargo requirements in the authorization. Do not send unencrypted secrets or personal data. Confirm the recipient and channel before sending.

### Consolidated report

Use `assets/templates/vulnerability-report.md`. The machine-readable frontmatter references individual finding files. Keep `report_status: "draft"` until every referenced finding is `verified`; only then set `final`. Sections:

- **Executive summary:** what was tested, how many verified findings, highest risk, overarching themes.
- **Scope and authorization:** assets, exclusions, mode, authorization reference, dates/windows.
- **Methodology:** how the surface was mapped and validated; tools actually used, with versions.
- **Findings summary:** table of ID, title, status, severity, affected asset.
- **Limitations:** untested areas, assumptions, constraints.

Include only verified findings in a final report. If the program wants a single combined document, export each finding after validation checks pass.

## 9. Drafts and unverified candidates

Drafts can contain unverified work for internal use. Label clearly:

- Frontmatter `status` uses the evidence ladder values.
- Unverified findings use `severity: "unrated"` and omit CVSS.
- `report_status: "draft"` while any finding is unverified.
- In prose, say "Candidate — not yet validated" and list the validation blocker. Do not place candidates in an Executive Summary as confirmed issues.
- `report_validator.py --final` rejects unverified findings and draft reports.

Do not send a draft as if it were final. When sharing early for triage, tell the recipient explicitly what is verified and what is still being tested.

## 10. Review before submission

Run:

```bash
python3 scripts/evidence_manifest.py --verify <engagement>/manifest.json --base-dir <engagement>
python3 scripts/report_validator.py <engagement>/findings/BF-001.md --base-dir <engagement> --final
python3 scripts/report_validator.py <engagement>/reports/report.md --base-dir <engagement> --final
```

Then read the report as a triager:

- [ ] Can I identify the exact asset and role in ten seconds?
- [ ] Can I reproduce with owned accounts without guessing?
- [ ] Does each factual claim have a citation to evidence or an observation?
- [ ] Is the expected behavior justified, not assumed?
- [ ] Is the impact demonstrated and not inflated?
- [ ] Are secrets and other users' data absent?
- [ ] Is the severity rationale consistent with the program's rules?
- [ ] Is remediation specific?
- [ ] Are limitations honest?
- [ ] Are any unverified candidates excluded from the final version?

## 11. After submission

- Keep finding IDs, versions, and manifest stable.
- When adding evidence, update the manifest, finding, and report; revalidate.
- Respond to triage with focused answers and new evidence, not arguments about severity.
- If a finding is marked duplicate or informative, compare the referenced report if shared and record what new information, if any, remains.
- Request permission before publishing any details; respect embargoes and program rules.
