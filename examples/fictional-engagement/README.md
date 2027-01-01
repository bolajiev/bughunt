# Fictional engagement example

This directory is a complete, offline example of a bughunt engagement. **Everything in it is fictional.** Hosts use the reserved `.example` TLD, all names and organizations are invented, evidence contains no live credentials, and no system should be contacted.

## Authorization section

For demonstration, `scope.json` records a fictional program authorization confirmed on 2026-12-20 by a fictional private program. In a real engagement, replace this with the actual published policy or written authorization reference and do not set `authorization.confirmed` to true until it is real.

## Files

- `engagement.json` — intake metadata, fictional program rules, two researcher-owned accounts, no credentials.
- `scope.json` — explicit host, protocol, port, allowed path prefix `/v1`, excluded `/v1/admin`, allowed categories, and a fictional one-request-per-second limit.
- `evidence/E-001-response.txt` — sanitized fictional response showing tenant B's account receiving tenant A's invoice.
- `evidence/E-002-baseline.txt` — baseline response for the caller's own tenant B invoice.
- `findings/BF-001.md` — verified finding in the bundled finding format.
- `reports/report.md` — final consolidated report referencing the finding.
- `manifest.json` — SHA-256 manifest covering `evidence/`.

## Offline checks

From the repository root:

```bash
python3 .agents/skills/bughunt/scripts/scope_guard.py \
  --scope examples/fictional-engagement/scope.json \
  --mode active-safe --category authorization \
  --operation "Compare two researcher-owned fictional invoices" --operation-confirmed \
  --url https://api.northwind.example/v1/invoices/1001

python3 .agents/skills/bughunt/scripts/evidence_manifest.py \
  --verify examples/fictional-engagement/manifest.json \
  --base-dir examples/fictional-engagement

python3 .agents/skills/bughunt/scripts/report_validator.py \
  examples/fictional-engagement/reports/report.md \
  --base-dir examples/fictional-engagement --final
```

All three commands are offline. The scope guard checks the configured scope and records a permitted active-safe decision, but it sends no request to the fictional host. The example evidence and report are validated by the repository's full validation suite.

## Updating the example

If you change an evidence file, regenerate the manifest and rerun the report validator:

```bash
rm examples/fictional-engagement/manifest.json
python3 .agents/skills/bughunt/scripts/evidence_manifest.py evidence \
  --base-dir examples/fictional-engagement \
  --output examples/fictional-engagement/manifest.json
```

Keep the finding's `evidence_manifest` reference and hashes consistent with the new manifest.
