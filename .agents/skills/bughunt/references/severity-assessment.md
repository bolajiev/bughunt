# Severity and impact assessment

Severity is a communication tool, not a trophy. Use the program's severity definitions first, then a transparent technical rationale, and only then a CVSS vector if it adds clarity or the program requires it.

## 1. Order of authority

1. **Published program severity guidance.** Many programs define critical/high/medium/low using their own asset value, data sensitivity, exploit preconditions, or payout tiers. Follow it. Quote or reference the relevant rule in the finding's Severity section.
2. **Demonstrated security impact.** What the evidence shows the issue allows, for whom, and under which preconditions.
3. **CVSS base score and vector,** when appropriate, as a standardized supplement.
4. **Business context** supplied by the program or engagement owner (financial, regulatory, tenant isolation).

If the program's guidance and CVSS disagree, the program's guidance wins for that program. Explain the difference briefly rather than forcing CVSS to match a desired label.

## 2. Define the impact precisely

Write one or two sentences:

> "An authenticated member of tenant A can read the invoice identifier, amount, and status of another tenant's invoice by supplying its numeric ID. Write access and bulk listing were not tested."

This is stronger than "critical IDOR leads to full account takeover of all customers."

Separate:

- **Demonstrated:** directly shown by evidence ("read invoice 1001 owned by account B").
- **Inferred:** plausible extension requiring assumptions ("could likely modify the same object if the PATCH handler shares the lookup")—label it as not tested.
- **Out of scope / not tested:** write access, other tenants, admin views, data export.

Do not use words like "all," "any," "full," or "mass" unless the evidence establishes that scale. Do not claim account takeover from a read-only data leak without a demonstrated path to credentials or session material.

## 3. Factors that move severity

### Increase

- Cross-tenant or cross-user boundary crossing with sensitive data or actions.
- Unauthenticated reachability, or only a low-privilege normal account required.
- Security-sensitive actions: account recovery, MFA changes, email change, API key creation, role/permission changes, payments, exports, admin functions.
- Broad scope: many users/tenants affected, bulk access, persistent access, or no user interaction.
- Reliable exploitation with few preconditions and clear reproducibility.
- Data types with high harm: authentication material, financial, health, government identifiers, private communications, or regulated data.

### Decrease

- Requires an administrator or highly privileged role that already controls the affected data/function.
- Requires local access, victim-owned malicious configuration, or an unrealistic chain of independent conditions.
- Exposes only data that is already public or belongs to the caller.
- Affects only the researcher's own account/session (self-XSS, self-only settings) with no cross-user effect.
- Missing hardening control with no demonstrated exploit path (for example a header that would only matter if another weakness existed).
- Impact speculation depends on an untested assumption or an uncertain deployment version.

### Do not overstate

- An open redirect is not automatically high; it depends on a security-relevant chain that is shown or clearly plausible.
- Reflected XSS that requires victim interaction is not automatically critical.
- A permissive CORS header that credentials cannot use is not data exposure.
- An exposed storage bucket name or metadata listing is not proof that customer objects were readable.
- A race condition that yields one duplicate owned coupon is not "unlimited financial loss."
- An SSRF callback to your own listener does not prove cloud metadata access.
- A leaked key's severity depends on its actual privileges; verify only when authorized and safe.

## 4. Qualitative severity guide

Use this as a starting point, then adjust to program rules.

| Label | Typical meaning | Examples (if demonstrated) |
| --- | --- | --- |
| Critical | Broad compromise of high-value systems or data, often unauthenticated or with minimal preconditions | Authentication bypass to admin; cross-tenant read/write of sensitive customer data at scale; remote code execution with meaningful reach; payment logic giving systemic financial loss |
| High | Serious confidentiality, integrity, or access-control impact for many users or sensitive functions | Stored XSS executing in an admin/staff context; BOLA exposing sensitive objects across tenants; privilege escalation to admin; authentication token forgery |
| Medium | Meaningful security impact limited by privileges, interaction, scope, or data sensitivity | Reflected XSS with user interaction; CSRF on a significant account setting; missing authorization on a limited low-sensitivity object type; coupon logic with bounded loss |
| Low | Limited impact, narrow preconditions, or low-sensitivity exposure | Account enumeration with a realistic but limited follow-on; minor information disclosure; low-impact business rule deviation; missing headers only when a concrete effect exists |
| Informational | Hardening or observation with no demonstrated security impact | Best-practice header absent, version banner, public documentation, intentionally public data |

Program-specific scales may call these "P1–P5," "none/low/medium/high/critical," or use reward ranges. Record both only if useful; do not invent a platform label that the program does not use.

## 5. CVSS usage

CVSS (Common Vulnerability Scoring System) is maintained by FIRST. CVSS v4.0 is the current generation; v3.1 remains widely required by programs and platforms. Use the version the program specifies. If it specifies none, CVSS v3.1 is often the most compatible for bug bounty submissions; include the vector and version, not a bare number.

Do not claim a score you did not derive. If computing manually is error-prone, provide the vector only and state the version, or use the official calculator. Do not invent a base score.

### CVSS v3.1 quick reference

Vector form: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

- **AV** Attack Vector: N network, A adjacent, L local, P physical.
- **AC** Attack Complexity: L low, H high.
- **PR** Privileges Required: N none, L low, H high.
- **UI** User Interaction: N none, R required.
- **S** Scope: U unchanged, C changed.
- **C/I/A** Confidentiality/Integrity/Availability impact: H high, L low, N none.

Score the demonstrated vulnerability, not a chain you did not test. If the issue crosses a security scope (for example, a component vulnerability affecting another component's resources), Scope may be Changed; justify it.

Example: an authenticated low-privilege user reads another tenant's confidential object over the network without interaction:

`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` — base 6.5 (Medium), with program context potentially raising it to High if the program treats cross-tenant data as high. Verify the numeric score with an official calculator before quoting it.

### CVSS v4.0 quick reference

Vector form: `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`

CVSS v4.0 separates vulnerable-system (`VC/VI/VA`) and subsequent-system (`SC/SI/SA`) impacts and adds Attack Requirements (`AT`) and exploit maturity/environmental metrics. Because scoring is more nuanced, supply the full vector from the FIRST calculator and explain the key choices (attack vector, privileges, interaction, vulnerable vs subsequent system impact). Do not translate a v3.1 score into v4.0 without recalculating.

### When not to use CVSS

- The program forbids vectors or uses its own rubric.
- The issue is a business-logic flaw or design weakness that does not map cleanly to a base metric.
- Key facts are unverified; use `unrated` and keep the finding non-final.

For unverified statuses (`theoretical`, `suspected`, `candidate`), leave `severity: "unrated"` and omit CVSS. This is enforced by `report_validator.py`.

## 6. Severity rationale template

Use this structure in the finding's Severity section:

> **Program classification:** High. The program's policy treats cross-tenant access to customer records as high severity (policy reference/date).
>
> **Demonstrated impact:** An authenticated member of one tenant read another tenant's invoice ID, amount, and status using the normal invoice endpoint. Two researcher-owned tenants were used; write operations and bulk listing were not tested.
>
> **Preconditions:** Any active member account; knowledge of a valid invoice identifier; no special configuration. No user interaction was required.
>
> **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (vector provided for standardization; program classification above governs).
>
> **Why not higher:** Only a single owned record was tested and no modification was shown. Why not lower: the boundary is tenant isolation and the exposed fields are customer billing data.

## 7. Chains and escalation

Programs sometimes value chains more than their parts, but unverified links should not be priced as a completed chain.

- Present each confirmed component with its own evidence.
- Describe the chain only if each step is demonstrated or clearly labeled as inferred.
- Do not use a harmless first step to justify testing a dangerous next step.
- If a chain requires accessing real user data or third-party systems, stop at the safe boundary and report the limitation.

## 8. Common severity mistakes

| Mistake | Correction |
| --- | --- |
| Picking CVSS first and reverse-engineering the narrative | Start with program guidance and demonstrated impact, then add CVSS |
| Rating a scanner's "high" as high | Reproduce and assess actual behavior |
| Calling missing headers "medium" with no exploit path | Informational unless a concrete impact is shown |
| Treating all authorization bugs as critical | Scope by object sensitivity, write vs read, tenant boundary, preconditions |
| Claiming "all users" from one owned object | Describe what was tested and label extrapolation |
| Using "account takeover" for a data leak | Account takeover requires control of authentication or session material |
| Keeping a high rating after validation narrows the issue | Update severity with the new evidence |

## 9. Final severity checklist

- [ ] Program guidance checked and cited.
- [ ] Demonstrated impact stated without inflation.
- [ ] Preconditions and attacker starting position explicit.
- [ ] Inferred impact clearly labeled.
- [ ] CVSS vector valid, version stated, and used only when appropriate.
- [ ] Severity consistent with status (unrated until verified).
- [ ] Limitations explain what was not tested.
