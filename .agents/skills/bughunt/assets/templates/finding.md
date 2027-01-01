---
record_type: "finding"
finding_id: "{{FINDING_ID}}"
title: "{{TITLE}}"
target: "{{TARGET_ASSET}}"
category: "{{CATEGORY}}"
status: "suspected"
confidence: "low"
severity: "unrated"
discovered_at: "{{DISCOVERED_AT}}"
validated_at: null
scope_reference: "scope.json"
evidence_refs: []
---

# {{TITLE}}

<!--
Frontmatter values above are JSON literals and the file is YAML-compatible.
Status ladder: theoretical, suspected, candidate, reproduced, verified.
Only verified findings may enter a final report. Keep severity "unrated" and
omit cvss until the finding is verified. Set validated_at when the finding
reaches reproduced. Add evidence_manifest and cvss only when they apply.
-->

## Summary

<!-- What is the issue, in two or three sentences? -->

## Affected asset

<!-- Exact in-scope URL, API operation, component, or source path. -->

## Weakness

<!-- Explain the underlying technical defect and the security boundary it crosses. -->

## Preconditions

<!-- State required roles, accounts, configuration, and researcher-owned data. -->

## Reproduction steps

1. <!-- Smallest known sequence using researcher-controlled accounts and objects. -->

## Expected result

<!-- What the application should have done. -->

## Actual result

<!-- What the application actually did, tied to evidence. -->

## Security impact

<!-- Realistic consequences for the program's data, users, or business. Separate demonstrated impact from inferred impact. -->

## Evidence

<!--
List each sanitized artifact. Prefer the manifest as the source of hashes.
| Evidence ID | File | What it shows |
| --- | --- | --- |
| E-001 | evidence/ | Redacted request/response showing the boundary crossing |
-->

## Severity

<!-- Program-specific severity first. Then justify impact and, when appropriate, provide a CVSS v4.0 or v3.1 vector. -->

## Remediation

<!-- Practical, specific corrective actions with defense in depth where useful. -->

## Limitations

<!-- State what could not be tested safely, what remains uncertain, and any environmental assumptions. -->
