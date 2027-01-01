# Usage

This guide covers the command-line tools and the day-to-day workflow. For agent behavior, see the installed `SKILL.md` and the references it routes to. Every script is offline, has `--help`, uses only the Python standard library, and returns meaningful exit codes.

## 1. Requirements and invocation

- Python 3.11+
- Run commands from the repository root, or replace `.agents/skills/bughunt` with the installed skill path (for example `~/.agents/skills/bughunt`).

```bash
SKILL=.agents/skills/bughunt
python3 "$SKILL/scripts/scope_guard.py" --help
```

No script reads credentials from environment variables, sends telemetry, resolves DNS, or uploads data.

## 2. Script reference

### `engagement_init.py`

Creates a new engagement workspace from bundled templates. It never overwrites an existing path. Authorization starts unconfirmed unless a validated `--scope-file` says otherwise.

```text
engagement_init.py --workspace DIR --name NAME
    [--slug SLUG] [--type {bug-bounty,private-program,penetration-test,lab}]
    [--platform TEXT] [--program-url URL] [--researcher TEXT]
    [--scope-file SCOPE_JSON]
```

What it creates:

```text
<workspace>/
├── README.md
├── engagement.json
├── scope.json
├── testing-checklist.md
├── evidence-log.md
├── evidence/raw/
├── evidence/
├── findings/
├── reports/
└── notes/research-log.md
```

Exit codes: `0` created; `1` workspace already exists or I/O error; `2` invalid name/slug/type/scope/template.

Example:

```bash
python3 "$SKILL/scripts/engagement_init.py" \
  --workspace engagements/acme \
  --name "Acme Public Program" \
  --type bug-bounty \
  --platform "HackerOne" \
  --program-url "https://hackerone.com/acme-example" \
  --researcher "your-handle"
```

The platform and URL above are illustrative. Use the program's actual details. Store any credentials in a password manager, never in the workspace.

### `scope_guard.py`

Validates a target URL, or one redirect destination, against `scope.json` in a specified execution mode. It never makes network requests.

```text
scope_guard.py --scope SCOPE_JSON [--mode {offline,passive,active-safe,lab}]
    [--category CATEGORY] [--operation TEXT] [--operation-confirmed]
    --url URL [--location LOCATION] [--format {json,text}]
```

- `--mode` defaults to `offline`, which always returns `permitted: false` but still reports whether the URL matches scope.
- `--category` is optional for `passive` (defaults to `reconnaissance`); required for active modes to be permitted.
- `--operation` and `--operation-confirmed` are required for `active-safe` and `lab`.
- `--location` resolves one redirect `Location` against `--url` and evaluates the destination.
- `--format json` (default) prints one decision object; `text` prints a readable summary.

Exit codes: `0` permitted; `1` denied; `2` malformed scope/target/arguments.

Examples:

```bash
# Passive asset check
python3 "$SKILL/scripts/scope_guard.py" --scope scope.json --mode passive \
  --url https://app.example.com/

# Active-safe check: every gate must pass
python3 "$SKILL/scripts/scope_guard.py" --scope scope.json --mode active-safe \
  --category authorization \
  --operation "Compare two researcher-owned order objects" \
  --operation-confirmed \
  --url https://api.example.com/v1/orders/1001

# One redirect destination
python3 "$SKILL/scripts/scope_guard.py" --scope scope.json --mode active-safe \
  --category authorization --operation "Check post-login redirect" --operation-confirmed \
  --url https://example.com/login --location /account
```

Key output fields: `permitted`, `in_scope`, `reasons`, normalized URL, host, port, path, mode, category.

- `in_scope: true` with `permitted: false` means asset matching succeeded but a gate failed (for example unconfirmed authorization or outside a testing window).
- A malformed target returns exit code `2`; do not treat parsing errors as permission.
- The CLI accepts one URL per call. For batch pre-flight checks in your own code, import `ScopePolicy.evaluate`.

Scope rules and limitations: [authorization and scope reference](../.agents/skills/bughunt/references/authorization-and-scope.md).

### `redact_secrets.py`

Creates a redacted copy of a UTF-8 text, JSON, or HAR file. It never overwrites the input and never uploads content.

```text
redact_secrets.py INPUT --output OUTPUT [--mode {auto,text,json}]
    [--force] [--quiet]
```

- `auto` treats `.json` and `.har` as JSON and other files as text.
- `--force` replaces an existing **output**; it does not permit overwriting the input.
- Input limit: 100 MB.

Exit codes: `0` output written (including when no pattern matched); `1` output exists and `--force` not supplied; `2` input/JSON/encoding/usage error.

Example:

```bash
python3 "$SKILL/scripts/redact_secrets.py" evidence/raw/capture.har \
  --output evidence/capture-redacted.har
```

The command prints categories and counts, never values. If it reports zero matches it also warns you to review manually. Always inspect the output; redaction is heuristic.

Covered patterns include Authorization/Cookie/Set-Cookie headers, bearer/basic credentials, JWTs, private key blocks, URL userinfo, common provider token formats, sensitive JSON keys, cookie values, and OAuth-style query secrets. See [evidence management](../.agents/skills/bughunt/references/evidence-management.md) for limitations.

### `har_analyzer.py`

Analyzes a local HAR file and emits endpoint, method, parameter, and request metadata with sensitive values redacted and bodies omitted.

```text
har_analyzer.py INPUT.har [--output FILE] [--format {json,markdown}]
    [--redact-all-values] [--force]
```

- Without `--output`, prints to stdout. With `--output`, refuses to replace an existing file unless `--force`.
- `--redact-all-values` redacts every query and form value, not only recognized sensitive ones.
- Input limits: 100 MB, 100,000 entries. Invalid HAR structure returns exit code `2`.
- Raw body text is never included, even without `--redact-all-values`. Body metadata contains parameter names and `[REDACTED]` values, lengths, and a flag indicating the raw body was omitted.
- Cookies always have redacted values. Sensitive headers and token patterns are redacted. Non-sensitive query values remain by default.
- JSON body field names are collected to a shallow depth (up to three levels; list indexes up to 25); these names may themselves be sensitive, so review output.

Exit codes: `0` success; `1` output exists without `--force`; `2` HAR/usage/read error.

Typical sequence:

```bash
python3 "$SKILL/scripts/redact_secrets.py" evidence/raw/capture.har \
  --output evidence/capture-redacted.har
python3 "$SKILL/scripts/har_analyzer.py" evidence/raw/capture.har \
  --output notes/har-summary.json
```

### `evidence_manifest.py`

Generates or verifies a sorted SHA-256 manifest. Symlinks are rejected. Relative input paths are resolved from `--base-dir`.

```text
# Generate
evidence_manifest.py PATH [PATH ...] [--base-dir DIR]
    [--output MANIFEST] [--force]

# Verify
evidence_manifest.py --verify MANIFEST [--base-dir DIR] [--format {json,text}]
```

- Generate mode defaults `--base-dir` to the current directory and writes JSON to stdout unless `--output` is given. `--force` replaces an existing manifest.
- Verify mode defaults `--base-dir` to the manifest's directory. It rescans the recorded `roots`, excluding the manifest itself, and reports missing, changed (size or hash), and extra files.
- Manifest entries are POSIX relative paths. Files outside the base directory, symlinks, duplicate paths, malformed hashes, and non-canonical entries are rejected.

Exit codes: `0` manifest written or verification OK; `1` verification has missing/changed/extra files or output exists without `--force`; `2` manifest/scope/I/O/usage error.

Example:

```bash
python3 "$SKILL/scripts/evidence_manifest.py" evidence \
  --base-dir engagements/acme \
  --output engagements/acme/manifest.json

python3 "$SKILL/scripts/evidence_manifest.py" \
  --verify engagements/acme/manifest.json --base-dir engagements/acme
```

Keep the manifest inside the engagement root, not inside a directory you are hashing, unless you accept that it is excluded from the manifest set. Generating a new manifest does not prove the old one; archive old manifests if you need a history.

### `report_validator.py`

Validates one or more finding or consolidated report Markdown files. All references (`evidence_refs`, `scope_reference`, `evidence_manifest`, `finding_files`) are relative to `--base-dir`, which defaults to the current directory.

```text
report_validator.py DOCUMENT [DOCUMENT ...] [--base-dir DIR]
    [--final] [--format {text,json}]
```

- `--final` requires verified findings. For a consolidated report it also requires `report_status: "final"`.
- A consolidated report with `report_status: "final"` is gated even without `--final`.
- `--format json` emits `valid`, `finding_count`, and per-document results, including nested finding results for a report.

Exit codes: `0` all valid; `1` one or more validation errors (including missing referenced files inside a document); `2` missing top-level document, missing base directory, or top-level read error.

Example:

```bash
python3 "$SKILL/scripts/report_validator.py" \
  engagements/acme/findings/BF-001.md \
  --base-dir engagements/acme --final

python3 "$SKILL/scripts/report_validator.py" \
  engagements/acme/reports/report.md \
  --base-dir engagements/acme --final --format json
```

## 3. Scope file

Start with [assets/templates/scope.json](../.agents/skills/bughunt/assets/templates/scope.json). The full field reference is in [authorization and scope](../.agents/skills/bughunt/references/authorization-and-scope.md).

```json
{
  "schema_version": "1.0",
  "engagement": { "name": "Example Program", "type": "bug-bounty", "notes": "" },
  "authorization": {
    "confirmed": false,
    "confirmed_by": "",
    "confirmed_at": "",
    "evidence": "",
    "lab_environment": false
  },
  "targets": {
    "domains": ["app.example.com"],
    "subdomains": ["api.example.com"],
    "wildcard_domains": ["*.beta.example.com"],
    "ip_addresses": [],
    "cidr_ranges": [],
    "excluded_domains": ["admin.example.com"],
    "excluded_ips": [],
    "excluded_cidrs": [],
    "protocols": ["https"],
    "ports": [443],
    "paths": ["/"],
    "excluded_paths": ["/admin"],
    "testing_windows": [
      {"start": "2027-01-01T09:00:00Z", "end": "2027-01-01T17:00:00Z"}
    ]
  },
  "testing": {
    "allowed_categories": ["reconnaissance", "authorization", "authentication"],
    "forbidden_categories": ["denial-of-service"],
    "rate_limits": {"requests_per_second": 1, "notes": "Per program rules."},
    "notes": ""
  }
}
```

This example is illustrative; replace it with the actual program's scope. A wildcard `*.beta.example.com` does not include `beta.example.com`; list the base separately if it is in scope. Ports and protocols must be explicit. Quote timestamps with timezones. The authorization example is intentionally unconfirmed.

## 4. Engagement metadata

`engagement.json` captures intake facts that are not machine-enforced by the scope guard:

- identity (`engagement_id`, `name`, `slug`, `engagement_type`);
- program details (`platform`, `program_url`, `program_rules.*`);
- `researcher`, `created_at`, `status`;
- `authorized_accounts` as objects with alias, role, ownership, notes (never passwords or tokens);
- `documentation`, `source_code`, and general `notes`.

There is no validator for `engagement.json` beyond it being valid JSON and initialized by `engagement_init.py`; it is a working record, not an authorization token. Keep authorization in `scope.json` and the rules source.

## 5. Finding format

Use [finding.md](../.agents/skills/bughunt/assets/templates/finding.md). Frontmatter values are JSON literals and therefore also valid YAML:

```yaml
---
record_type: "finding"
finding_id: "BF-001"
title: "Descriptive, specific title"
target: "https://api.example.com/v1/orders/1001"
category: "authorization"
status: "verified"
confidence: "high"
severity: "high"
discovered_at: "2027-01-01T10:00:00Z"
validated_at: "2027-01-01T12:00:00Z"
scope_reference: "scope.json"
evidence_refs: ["evidence/E-001-response.txt"]
evidence_manifest: "manifest.json"
cvss: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
---
```

Field rules enforced by `report_validator.py`:

| Field | Rule |
| --- | --- |
| `record_type` | `finding` |
| `finding_id` | 3–64 characters, letters/digits plus `._-`, unique within a report |
| `title` | Non-empty, at most 200 characters, exactly matches the H1 |
| `target` | Exact asset; if an HTTP(S) URL, it must be in scope under `scope_reference` (offline membership check) |
| `category` | Lowercase slug such as `authorization`, `authentication`, `business-logic` |
| `status` | `theoretical`, `suspected`, `candidate`, `reproduced`, `verified` |
| `confidence` | `low`, `medium`, `high` |
| `severity` | `unrated`, `info`, `low`, `medium`, `high`, `critical` |
| `discovered_at` | Timezone-aware ISO-8601 |
| `validated_at` | Null for `theoretical`, `suspected`, `candidate`; required for `reproduced` and `verified`; not earlier than discovery |
| `scope_reference` | Relative path to the engagement scope JSON (fragment allowed for file lookup) |
| `evidence_refs` | List of relative paths to non-empty evidence files; required for candidate/reproduced/verified |
| `evidence_manifest` | Optional relative path to a manifest; every ref must be listed and match hash/size |
| `cvss` | Optional; format `CVSS:4.0/...`, `CVSS:3.1/...`, or `CVSS:3.0/...`; only on verified, rated findings |

Status-specific rules:

- `theoretical`, `suspected`, `candidate` must use `severity: "unrated"` and omit `cvss`.
- `candidate` must leave `validated_at: null` (validation is pending).
- `reproduced` requires `validated_at` and evidence; it may have a severity but still cannot enter a final report.
- `verified` requires `validated_at`, evidence, a rated severity, and medium/high confidence.
- Final reports accept only `verified` findings.

Required sections are listed in [report-writing](../.agents/skills/bughunt/references/report-writing.md) and implemented by `report_validator.FINDING_SECTIONS`.

## 6. Consolidated report format

Use [vulnerability-report.md](../.agents/skills/bughunt/assets/templates/vulnerability-report.md). Frontmatter:

```yaml
---
record_type: "report"
report_id: "REPORT-001"
title: "Example Program Security Assessment"
engagement: "Example Program"
prepared_at: "2027-01-02T09:00:00Z"
report_status: "draft"
finding_files: ["findings/BF-001.md"]
---
```

- `report_status` is `draft` or `final`.
- Required H2 sections: Executive summary, Scope and authorization, Methodology, Findings summary, Limitations.
- `finding_files` must reference valid finding documents under the base directory; nested reports are rejected.
- A draft may include unverified findings. A final report, or any run with `--final`, may include only `verified` findings and requires `report_status: "final"`.

The report's own `findings` are not embedded. The final exported document can be assembled by appending the validated finding sections after the cover report, if the program expects one file. Keep the validated Markdown source files as the source of truth.

## 7. Evidence log and checklist

- `evidence-log.md`: register each Evidence ID, capture time, finding, target, description, collector, redacted file, hash, and manifest verification state.
- `testing-checklist.md`: human checklist for authorization, accounts, research, evidence, and reporting. Checking boxes is not authorization or proof; it is a process reminder.

## 8. Exit-code summary

| Script | 0 | 1 | 2 |
| --- | --- | --- | --- |
| `scope_guard.py` | Permitted | Denied | Scope/target/usage error |
| `engagement_init.py` | Created | Exists/I/O error | Validation/template/scope error |
| `redact_secrets.py` | Output written | Output exists without force | Input/format/usage error |
| `har_analyzer.py` | Output written | Output exists without force | HAR/input/usage error |
| `evidence_manifest.py` (generate) | Written | Output exists without force | Input/manifest error |
| `evidence_manifest.py --verify` | Verified | Mismatch | Manifest/I/O error |
| `report_validator.py` | Valid | Validation errors | Top-level missing file/base/read error |

Scripts never return `0` when a requested check fails.

## 9. Common usage patterns

### Start a new engagement and validate scope

```bash
python3 "$SKILL/scripts/engagement_init.py" --workspace engagements/acme --name "Acme"
# edit engagements/acme/engagement.json and scope.json
python3 "$SKILL/scripts/scope_guard.py" --scope engagements/acme/scope.json \
  --mode passive --url https://app.example.com/
```

### Prepare a finding with evidence

```bash
# 1. redact a copy
python3 "$SKILL/scripts/redact_secrets.py" evidence/raw.txt \
  --output engagements/acme/evidence/E-001-response.txt
# 2. generate and verify the manifest
python3 "$SKILL/scripts/evidence_manifest.py" evidence \
  --base-dir engagements/acme \
  --output engagements/acme/manifest.json
python3 "$SKILL/scripts/evidence_manifest.py" \
  --verify engagements/acme/manifest.json --base-dir engagements/acme
# 3. validate the finding and report
python3 "$SKILL/scripts/report_validator.py" \
  engagements/acme/findings/BF-001.md --base-dir engagements/acme --final
python3 "$SKILL/scripts/report_validator.py" \
  engagements/acme/reports/report.md --base-dir engagements/acme --final
```

### Re-verify evidence before a retest

```bash
python3 "$SKILL/scripts/evidence_manifest.py" \
  --verify engagements/acme/manifest.json --base-dir engagements/acme
```

If verification fails, do not edit files in place to make it pass. Determine which copy changed, preserve both versions if needed for audit, regenerate the manifest, and update affected findings.
