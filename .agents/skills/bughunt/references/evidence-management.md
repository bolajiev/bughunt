# Evidence management

Evidence must be sufficient to prove the finding, safe to handle, reproducible, and free of unrelated personal or secret data. Preserve originals; share only minimized, redacted copies with verified hashes.

## 1. Evidence principles

- **Relevance:** capture only what supports or refutes the hypothesis. More data increases risk and rarely improves a report.
- **Integrity:** never edit an original. Create derivative copies and record what changed.
- **Provenance:** record who captured it, when (UTC), from which target/account/object, and how.
- **Minimization:** exclude unrelated users, records, tokens, emails, and internal data.
- **Sanitization:** redact credentials and session material before sharing; review manually because pattern matching is imperfect.
- **Reproducibility:** pair each artifact with the request/steps and expected-vs-actual explanation.
- **Retention:** keep evidence only as long as needed and per program rules; delete safely when done.

## 2. Workspace layout

```text
engagements/<slug>/
├── engagement.json
├── scope.json
├── manifest.json
├── evidence/
│   ├── raw/                 # originals; never committed or shared
│   ├── response-1001.txt    # sanitized, shareable artifact
│   └── har-summary.json     # derived metadata
├── findings/
│   └── BF-001.md
├── reports/
│   └── report.md
└── notes/
    ├── research-log.md
    ├── attack-surface.md
    └── har-summary.json
```

Add `evidence/raw/` and any unredacted data to `.gitignore`. For highly sensitive originals, store them outside the repository in an encrypted, access-controlled location.

## 3. Naming and metadata

Use stable IDs and descriptive names:

- Findings: `BF-001`, `BF-002`; one Markdown file per finding.
- Evidence: `E-001-response.txt`, `E-002-dom-comparison.png`, `E-003-callback-log.txt`.
- Include finding ID and evidence ID mapping in the finding and evidence log.
- Record capture time in UTC, target URL/component, account role/alias, owned object IDs, and description.
- Never put emails, tokens, session IDs, personal names, or full URLs with secrets in filenames.

The bundled evidence log template (`assets/templates/evidence-log.md`) records Evidence ID, timestamp, finding ID, target/source, description, collector, file path, SHA-256, and manifest verification.

## 4. Capture checklist

For each artifact record:

- **What it is:** request/response excerpt, screenshot, HAR summary, log, callback capture, code snippet, configuration file.
- **Where from:** exact in-scope URL/component/version and environment.
- **How:** browser devtools export, manual copy, local listener, command output, supplied document.
- **Who:** researcher and account alias/role; never credentials.
- **When:** UTC timestamp.
- **Why:** which claim it supports and what it does not show.
- **Transformations:** redaction, truncation, formatting; the original stays unchanged.

For requests/responses, prefer a small text excerpt showing method, target, relevant headers (redacted), status, and relevant body fields. Avoid saving full account pages or bulk JSON.

For screenshots, crop to the relevant UI, hide unrelated browser tabs/notifications, and blur or redact secrets. A screenshot alone is weak for API findings; pair it with the request/response.

## 5. Secret redaction

Always work on a copy:

```bash
python3 scripts/redact_secrets.py evidence/raw-capture.txt \
  --output evidence/E-001-response.txt
```

For JSON or HAR, use `--mode json` explicitly if the extension is not `.json`/`.har`; `auto` detects those extensions. `--force` replaces only the output, never the input. The tool refuses to write over its input file.

What it redacts by default:

- Authorization, Proxy-Authorization, Cookie, and Set-Cookie headers (line and JSON forms), cookies in structured JSON, and cookie values in recognized name/value pairs.
- Password, secret, API key, token, session, CSRF, signature, credential, private key, JWT, OAuth code/state, assertion, and similar fields in key-value and JSON forms.
- Bearer tokens, Basic credentials in typical base64 form, JWTs, private key blocks.
- URL userinfo (credentials before the `@` in an HTTP URL, replaced with `[REDACTED]`) and common provider token formats (AWS, GitHub, Slack, Stripe, Google API, `sk-...` style keys).
- Sensitive query parameters such as `token`, `access_token`, `code`, and `state`.

What it cannot guarantee:

- Custom or proprietary token formats, secrets in prose, values without a recognizable key or pattern, secrets embedded in images/PDFs/screenshots, encoded or encrypted blobs, secrets split across lines, or non-UTF-8 content.
- It can over-redact harmless values whose names match sensitive patterns (for example a JSON field literally named `state`).
- It does not interpret semantic context; manual review of every shareable artifact is required.

After running it, open and inspect the redacted copy in a text editor or image viewer. Confirm no live credentials, session cookies, personal data, internal URLs beyond what is necessary, or unrelated tenant data remain. The script prints counts and categories, not values.

## 6. HAR files

HAR files contain full request/response bodies, cookies, headers, and often unrelated browsing. Treat them as highly sensitive.

Use both tools:

```bash
# 1. Redacted HAR copy (retain structure; raw bodies may still contain sensitive data)
python3 scripts/redact_secrets.py evidence/raw/capture.har \
  --output evidence/capture-redacted.har

# 2. Analyze metadata locally; raw bodies are omitted
python3 scripts/har_analyzer.py evidence/raw/capture.har \
  --output notes/har-summary.json
```

Or analyze the already redacted HAR. The analyzer:

- Reads only a local UTF-8 HAR file, with a 100 MB size limit and 100,000-entry limit.
- Outputs endpoints, methods, query parameter names, statuses, request counts, and selected headers.
- Redacts sensitive query values by default; `--redact-all-values` redacts every query and form value.
- Always redacts cookie values and recognized sensitive headers.
- Never includes raw request or response bodies; body metadata contains parameter names and redacted values only, and JSON body field names are collected up to a shallow depth. `text_length` and `content_size` are sizes, not contents.
- Labels the endpoint origin as `unparsed` if a malformed URL cannot be parsed.

Limitations: paths may contain tokens in unusual formats; non-sensitive query values remain by default; custom headers without recognized names may survive unless their value matches a token pattern; JSON field names can themselves be sensitive. Do not share raw HARs. Review the summary before attaching it.

## 7. SHA-256 manifest

Generate a manifest after finalizing the evidence set:

```bash
python3 scripts/evidence_manifest.py evidence \
  --base-dir engagements/acme \
  --output engagements/acme/manifest.json
```

Behavior:

- Paths are POSIX-style and relative to `--base-dir`; relative input paths are interpreted from that base. Files outside the base are rejected.
- Files are sorted; each entry records size and SHA-256. Files under the evidence inputs are hashed; the manifest output itself is excluded when it lies inside a hashed directory.
- Symlinks are rejected rather than followed, preventing silent inclusion of files outside the evidence tree.
- `generated_at` is UTC; content hashes are deterministic, so re-running on unchanged evidence produces the same file entries (the timestamp changes).
- Manifest fields include `schema_version`, `tool`, `algorithm`, `generated_at`, `roots`, `total_files`, `total_bytes`, and `files`.

Verify:

```bash
python3 scripts/evidence_manifest.py --verify engagements/acme/manifest.json \
  --base-dir engagements/acme
```

Verification reports missing files, changed files (hash and size), and extra files under the manifest roots. Exit code `0` means verified, `1` means mismatch, `2` means manifest/I/O error. Re-verify after moving evidence; paths are relative to the base directory, not the manifest's absolute location.

When evidence changes legitimately (for example a new artifact or corrected redaction):

1. Keep the old manifest if you need an audit trail (name it with a date/version).
2. Regenerate and verify the new manifest.
3. Update `evidence_manifest` and hashes in affected findings, then rerun `report_validator.py`.

Limitations: manifests prove integrity relative to the recorded hashes; they do not prove who created the files or that the capture is truthful. Timestamps are not attested. A malicious actor who can rewrite both evidence and manifest can produce a consistent new pair, so retain originals separately and use version control or signed records where provenance matters.

## 8. Evidence references in findings

In finding frontmatter:

```yaml
evidence_refs: ["evidence/E-001-response.txt", "evidence/E-002-dom.png"]
evidence_manifest: "manifest.json"
```

Rules enforced by `report_validator.py`:

- References must be relative, inside the base directory, non-empty files.
- Duplicate references are errors.
- If `evidence_manifest` is set, each reference must appear in the manifest with matching raw-byte SHA-256 and size.
- Text evidence is scanned for known secret patterns; binary/large files get a warning that scanning was skipped.
- Evidence text files must be UTF-8 for scanning; screenshots and PDFs are not OCR-scanned.

The validator does not verify that an artifact actually depicts what the finding says. That is a human review responsibility.

## 9. Screenshots and recordings

- Capture only the relevant region. Blur or mask unrelated personal data, session IDs, email addresses, and tokens.
- Include the URL bar or page title when it helps prove origin, but avoid URLs with tokens.
- For XSS, capture the DOM/console result and the marker; a dialog alone is weak.
- Prefer short recordings only when the issue is inherently temporal (race, animation, multi-step flow). Store them like other evidence, hash them, and avoid narration containing personal data.
- OCR or browser redaction extensions can miss data; inspect manually.

## 10. Handling accidental exposure

If evidence unexpectedly contains third-party personal data, credentials, or other sensitive material:

1. Stop collecting. Do not open more records or downloads.
2. Remove the sensitive artifact from shareable folders if safe and permitted; preserve only what the program requires, in a controlled location.
3. Do not include the sensitive values in chat, tickets, or reports. Describe the exposure category and minimal proof.
4. Notify the program through its security contact or disclosure process according to its rules.
5. Record what happened and what you did with the data.

## 11. Retention and cleanup

- Follow the program's data-retention and deletion requirements; if none, keep only what is needed for the report and delete unneeded raw artifacts after resolution or the agreed period.
- Delete local secrets and unredacted downloads from shared machines and temporary directories.
- Do not publish evidence without authorization, even after a report is closed.
- Keep sanitized evidence and manifests if a retest or follow-up is likely, unless prohibited.
- Confirm cleanup without deleting the evidence referenced by an open report.

## 12. Evidence quality checklist

- [ ] Every claim in the finding maps to a specific evidence reference.
- [ ] Artifacts are minimal and directly relevant.
- [ ] Originals are separate and untouched.
- [ ] Redaction was run and manually reviewed.
- [ ] Hashes exist and verify.
- [ ] Screenshots are cropped and free of unrelated data.
- [ ] Secrets, tokens, and session identifiers are not present.
- [ ] Evidence limitations are documented in the finding.
