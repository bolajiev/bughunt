# Engagement testing checklist

Use this as a working checklist, not as evidence of authorization by itself.
Record the source and timestamp for every authorization fact.

## 1. Authorization and scope

- [ ] Published program rules or written authorization were read directly and recorded in `engagement.json`.
- [ ] In-scope domains, subdomains, wildcards, IPs, CIDRs, protocols, ports, and paths are listed explicitly in `scope.json`.
- [ ] Out-of-scope assets, exclusions, testing windows, rate limits, and forbidden categories are recorded.
- [ ] Authorization evidence (`confirmed_by`, `confirmed_at`, `evidence`) is recorded and accurate.
- [ ] The execution mode matches the engagement: offline, passive, active-safe, or lab.
- [ ] Unknown or ambiguous scope is treated as out of scope.

## 2. Accounts and data

- [ ] Only researcher-owned accounts or accounts explicitly supplied for testing are used.
- [ ] Test objects are created by the researcher and identifiers are recorded.
- [ ] No real user data is accessed, downloaded, modified, or retained to prove a finding.
- [ ] Account credentials are kept in a password manager, never in engagement files or evidence.

## 3. Research

- [ ] Attack-surface inventory distinguishes discovered assets from authorized targets.
- [ ] Hypotheses include observation, reasoning, boundary, preconditions, safest validation, and expected evidence.
- [ ] Tool availability and versions were checked locally before relying on a tool.
- [ ] Active tests were confirmed individually and stayed within rate limits and testing windows.
- [ ] Redirect destinations were checked with `scope_guard.py` before following them.

## 4. Evidence and validation

- [ ] Original evidence is preserved locally and never edited in place.
- [ ] Redaction ran before any sharing, and the redacted copy was reviewed manually.
- [ ] The evidence manifest was generated and verified.
- [ ] False positives were considered and ruled out with evidence where possible.
- [ ] Each finding has the correct status: theoretical, suspected, candidate, reproduced, or verified.
- [ ] Impact is demonstrated or clearly separated from inferred impact.

## 5. Reporting

- [ ] Unverified candidates are excluded from final reports or clearly labeled as drafts.
- [ ] Program-specific severity is considered before CVSS.
- [ ] The report passes `report_validator.py` (use `--final` for confirmed reports).
- [ ] Sanitized artifacts contain no live secrets or third-party private data.
- [ ] The report includes limitations and a practical remediation.
