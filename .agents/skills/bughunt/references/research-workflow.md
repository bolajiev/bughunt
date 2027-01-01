# Research workflow

bughunt uses a repeatable loop: understand, map, hypothesize, test minimally, and report only what survives. The workflow is designed to prevent two common failures: scanning without a question, and presenting a plausible guess as a confirmed vulnerability.

## 1. Phases at a glance

| Phase | Output | Gate to leave the phase |
| --- | --- | --- |
| A. Engagement intake | Filled `engagement.json`, `scope.json`, authorization record | Unknowns listed; mode chosen; active gates either pass or active testing stays disabled |
| B. Reconnaissance | Attack-surface inventory separating discovered from authorized assets | Every target to be touched is in scope; evidence paths recorded |
| C. Surface analysis | Entry points, inputs, roles, boundaries, sensitive operations, ownership map | Candidate areas ranked with reasons, not a generic vulnerability checklist |
| D. Hypotheses | Falsifiable hypotheses with preconditions, validation, expected evidence | Each has a safe next check and a stop condition |
| E. Validation | Reproduced or rejected candidates with sanitized evidence | Result is reproducible; alternative explanations addressed; status assigned |
| F. Reporting | Finding files and, when applicable, consolidated report | Evidence resolves; final gate passes; unverified material excluded or marked |

Phases are not purely linear. A validation result often changes the surface map or creates a sharper hypothesis. Return to the affected phase, update its artifact, and continue. Do not jump directly from a scanner alert to Phase F.

## 2. Reasoning block for every investigation

Use this compact structure before any network action or code execution. It makes reasoning auditable and keeps the next step proportional.

```text
Observation: The mobile client calls GET /v1/invoices/{id} with a numeric id. A researcher-owned account
received invoice 1001; the response shape includes an owner field.
Hypothesis: The endpoint may authorize by authenticated user but not by invoice ownership (BOLA).
Reasoning: The identifier is client-controlled and the operation is sensitive. The program permits
authorization testing with owned accounts.
Validation: As Account B, request Account A's owned invoice 1001 once. Compare with Account B's invoice 1002.
Scope/risk: https://api.example.com is in scope; active-safe; category authorization; low impact; stop on 5xx,
rate limit, or any data not owned by the supplied accounts.
Expected evidence: HTTP 200 with Account A's invoice fields, or 403/404 supporting a negative result.
Result: (fill after the check)
Next step: (promote, revise, or close the hypothesis)
```

If you cannot fill `Observation`, the next action is reconnaissance, not testing. If you cannot fill `Validation`, the hypothesis is not ready for active work.

## 3. Hypothesis quality

A useful hypothesis is specific, falsifiable, and tied to a boundary. Weak: "Test for IDOR." Stronger: "Invoice retrieval authenticates the caller but appears to omit ownership checks for the numeric `invoice_id`; a second tenant's account may read the first tenant's invoice."

Document each hypothesis in a table or note:

| Field | Question to answer |
| --- | --- |
| Component | Which route, handler, service, job, integration, or configuration? |
| Functionality | What user-visible or system process is involved? |
| Boundary | Which authentication, authorization, tenant, ownership, trust, or data boundary might fail? |
| Potential weakness | What specific check or invariant may be missing or inconsistent? |
| Why it might exist | What code, behavior, documentation, or architecture supports the idea? |
| Preconditions | Accounts, roles, objects, feature flags, timing, configuration, or data needed |
| Vulnerability class | Authorization, authentication, injection, business logic, client-side, cloud, etc. |
| Safest validation | Least intrusive request or check that could distinguish true from false |
| Expected impact | What an attacker could realistically do if true |
| Required evidence | Response, comparison, timing, state change, code path, or configuration proving it |

Keep a hypothesis at `theoretical` until there is a concrete artifact beyond speculation. Move it to `suspected` when observations point to a specific path or pattern. Promote to `candidate` when the validation plan, owned test data, and preconditions are ready.

## 4. Prioritization

Prioritize based on evidence and realistic impact, not on novelty or excitement. A simple ranking:

1. **Evidence strength:** direct code path or inconsistent observed behavior beats a generic pattern match.
2. **Boundary sensitivity:** authentication, cross-tenant access, payments, secrets, and admin actions usually matter more than a reflected value without execution.
3. **Reachability and preconditions:** an issue requiring only a normal account is more attractive than one needing an unlikely configuration.
4. **Validation safety:** a single low-impact comparison beats a test requiring bulk requests or state changes.
5. **Program value:** known program priorities and exclusions matter; do not test forbidden categories to "confirm they are excluded."

Record why a lower-priority item is deferred. Do not maintain a long checklist of unrelated vulnerability classes for every target.

## 5. Validation sequence

For each candidate:

1. **Re-confirm scope and gates.** Run the scope guard for the exact URL in the required mode and category. Confirm the operation with the user or engagement record when active-safe is needed.
2. **Prepare owned data.** Know which account owns which object. Use the least privileged account that can demonstrate the boundary.
3. **Take a baseline.** Capture the expected behavior for your own object or role. This distinguishes a bug from intended sharing.
4. **Run the minimal differentiating check.** Change one thing at a time: the account, role, identifier, tenant, HTTP method, or state. Avoid payload lists and broad fuzzing.
5. **Capture the response and context.** Record time, target, account role (not credentials), request shape, status, relevant headers, response body excerpt, and why it proves or disproves the hypothesis. Redact before storing shareable copies.
6. **Check alternative explanations.** Could the data be public? Is the account a member of the other tenant? Is an admin role expected? Is a proxy or cache returning stale content? Did the UI hide a permission that the API correctly enforces?
7. **Assign status and next step.** Promote only as far as evidence allows. Negative results are useful; record them so another researcher does not repeat the same dead end.

### Minimal-impact rules

- Prefer `GET`/read-only checks for access-control hypotheses. Do not modify or delete another user's data to prove read access.
- For write-path hypotheses, create objects you own and check whether another owned account can affect them. Never test writes against real users' objects.
- Use one request or a small bounded number where a single request provides the answer. Do not enumerate IDs, dump tables, or run timing attacks without explicit scope and a clear need.
- Do not use another account's credentials unless they were supplied for the engagement, and never use real customer credentials.
- Stop at the first evidence of exposed third-party data; do not open more records to "see how bad it is."

## 6. Status promotion and demotion

| Transition | Requires |
| --- | --- |
| `theoretical` → `suspected` | Concrete observation, code path, configuration, or pattern tied to a component |
| `suspected` → `candidate` | Testable statement, preconditions, owned test data plan, safe validation, and at least one artifact |
| `candidate` → `reproduced` | Controlled test against the current target with reproducible steps, timestamp, and evidence |
| `reproduced` → `verified` | Reproduction confirmed; false positives excluded; scope confirmed; impact assessed; evidence sanitized and hashed; finding passes validation |
| Any → lower status or closed | New evidence contradicts the claim, scope changes, or the test cannot be repeated |

Demotion is normal. If a test fails because the app correctly returns 403, update the hypothesis and record the negative result. Do not keep an old status because effort was already spent.

`scanner says high` is not evidence for promotion. `The response looked different` is not enough unless the difference is captured and explained. `The program pays for this class` does not make an instance real.

## 7. Handling inconclusive results

When results are inconclusive:

- State exactly what was observed and what remains unknown.
- Keep the status at `candidate` or `suspected` as appropriate; do not use `reproduced`.
- List the safest next check and the condition that would stop it.
- Check whether the ambiguity is caused by caching, asynchronous processing, feature flags, role differences, rate limiting, or a UI/API mismatch.
- If resolving it would require third-party data, bulk requests, service instability, or out-of-scope assets, stop and report the limitation.

## 8. Research log

Keep a short running log in `notes/research-log.md`:

- Date and time (UTC).
- Mode and category for any network action.
- Observation and source.
- Hypothesis ID and status change.
- Test performed, owned accounts/objects, result.
- Evidence references and redaction state.
- Stop conditions or blockers.
- Next decision.

The log should let a reviewer reconstruct what was done without exposing credentials or unredacted personal data.

## 9. End-of-phase review

Before reporting, review the whole chain:

- Does every confirmed claim trace to evidence?
- Are unverified candidates kept out of the final report?
- Is the impact demonstrated, or clearly labeled as inferred?
- Did any test touch an asset, method, data set, or rate outside the recorded scope?
- If yes, stop, disclose the deviation to the engagement owner as required, and preserve the relevant logs.

A clean negative result and a well-documented blocker are successful research outcomes. A speculative report with an attractive title is not.
