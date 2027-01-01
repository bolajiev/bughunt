# Troubleshooting

Start by reading the script's `--help` and the exact error text. Most scripts return `2` for malformed inputs and `1` for a denied or negative result; only `0` means success.

## 1. Skill activation

### The skill does not appear in OpenCode

- Confirm the directory is one of `$HOME/.config/opencode/skills/bughunt/`, `<repo>/.opencode/skills/bughunt/`, `<repo>/.agents/skills/bughunt/`, or another source listed in OpenCode's skills documentation.
- The file must be named exactly `SKILL.md` and live directly inside the `bughunt` directory, or be a root-level `bughunt.md`.
- The skill ID is path-derived and case-sensitive: use `@bughunt` in a prompt or load ID `bughunt` through the skill tool. The frontmatter display name is not the ID.
- Confirm `description` is present so the skill can be advertised.
- Run `/reload` in OpenCode. Config and skill changes are normally picked up live, so a full restart should not be required.
- If you installed with `--opencode-user`, run OpenCode from any directory; if you installed with `--opencode-repo`, OpenCode must be started inside that repository or a subdirectory.
- OpenCode config `skills` arrays can add other directories if you did not use a documented install location.

### The skill does not appear in Codex

- Confirm the directory is one of `$HOME/.agents/skills/bughunt/`, `<repo>/.agents/skills/bughunt/`, or a directory Codex scans in your workspace.
- Confirm `SKILL.md` is directly inside that directory, not nested another level.
- Run `$bughunt` explicitly. Codex CLI 0.176.0+ omits descriptions from the initial list by default, so implicit matching may not be obvious.
- Restart Codex if the skill still does not appear.
- In a repository, start Codex from the repository root or a subdirectory whose parent chain reaches the repository root.

### The skill does not appear in another client

- Check that client's documented skill directory. A skill installed with `--opencode-user` or `--codex-user` is not necessarily loaded by Claude Code or another client.
- Use `--opencode-user`, `--opencode-repo`, `--claude-user`, `--claude-repo`, or `--dest` as appropriate.
- Confirm the client supports the Agent Skills format and reads `SKILL.md`.
- Reload or restart the client as its documentation requires.

### Activation command

- OpenCode: `@bughunt` in a prompt, or let OpenCode load it automatically
- Codex: `$bughunt`
- Claude Code: `/bughunt`
- Other clients: their syntax plus `bughunt`

## 2. Installation and uninstall

### `existing installation found`

The destination already exists and update mode was not requested. Inspect it:

```bash
ls -la ~/.agents/skills/bughunt
```

If it is a bughunt installation you want to refresh:

```bash
./scripts/install.sh --codex-user --update
```

If it is a hand-made or modified skill, back it up before updating. Update overwrites shipped paths.

### `destination is a symlink` / `destination is a symlink or reparse point`

The installer and uninstaller refuse to write through or remove a symlink. Find what it points to, decide whether you want to manage that target directly, and remove the symlink only after confirming its destination. Installation through a symlink is intentionally unsupported.

### `Python 3.11 or newer is required`

Check which interpreter is being used:

```bash
command -v python3
python3 --version
```

Install Python 3.11+ or point the installer at a suitable interpreter:

```bash
PYTHON=/path/to/python3.12 ./scripts/install.sh --codex-user
```

On Windows, ensure `python` or `py -3` resolves to 3.11+.

### `staged skill failed validation`

Nothing was installed from that staging directory. Read the error above the message. Common causes:

- an incomplete repository checkout (missing reference or template);
- a broken relative Markdown link in a customized copy;
- a syntax error in a modified script;
- a missing Python standard-library component (rare in minimal Python builds).

Re-clone or fix the source and run the installer again.

### Update left old files behind

The installer removes files that were shipped previously and are no longer shipped, based on the previous manifest. Files not listed in the manifest are treated as user data and preserved. If an obsolete file has no manifest entry, review it and remove it manually.

### Uninstall refuses to delete

Uninstall only deletes files listed in `.bughunt-install-manifest`. If the manifest is missing, the directory may be a manual install or have been altered. Review its contents before removing anything manually. If the directory is the bughunt source tree, do not uninstall it; it is not an installed copy.

### `uninstall.sh` did not remove my engagement workspace

That is intentional. Files not in the install manifest are preserved. Move engagement workspaces to a separate research repository so they are independent of skill installation and uninstall.

## 3. Scope guard

### Exit code 1 with a reason

Exit code `1` means denied. Read `reasons` in JSON or text output.

| Reason | Meaning | Action |
| --- | --- | --- |
| `host is not listed in scope` | Exact host/wildcard isn't authorized, or subdomain is not covered by apex | Check program rules and scope file; do not broaden scope yourself |
| `host is explicitly excluded` | A host exclusion matched | Stop; exclusion wins |
| `path is explicitly excluded` | A path exclusion matched after normalization | Stop |
| `path is not covered by the allowed path prefixes` | URL path is outside listed prefixes | Use only authorized paths |
| `port ... is not allowed` / `protocol ... is not allowed` | Protocol/port mismatch | Confirm actual scope entry and target |
| `authorization.confirmed is not true` | Active-safe/lab gate failed | Do not run active tests; complete real authorization |
| `authorization.confirmed_by is empty` etc. | Incomplete authorization record | Fill only with true information |
| `a testing category is required` | Active mode without `--category` | Supply the category being tested |
| `testing category is explicitly forbidden` | Category blocked by program rules | Do not test that class |
| `testing category is not in allowed_categories` | Category not allowed | Re-check scope or choose permitted work |
| `an explicit operation description is required` | Active mode without `--operation` | Describe the exact confirmed operation |
| `the intended operation has not been confirmed` | Missing `--operation-confirmed` | Obtain explicit confirmation first |
| `lab mode requires authorization.lab_environment` | Lab target not designated | Do not use lab mode for production |
| `current time is outside every configured testing window` | Test outside allowed window | Wait for the window or ask program |
| `offline mode forbids network activity` | You used default/offline mode | Change mode only when authorization supports it |

### Exit code 2

The scope file or URL could not be parsed safely. Common cases:

- invalid JSON in `scope.json`;
- `schema_version` is not `"1.0"`;
- missing `targets.protocols`, `targets.ports`, or `targets.paths`, or an empty list;
- malformed URL: missing scheme, unsupported scheme, userinfo (`user@host`), backslash, invalid port, whitespace, malformed IPv6, malformed percent escape, invalid IDNA hostname, ambiguous numeric host like `127.1`;
- wildcard written as `*` or `*.` instead of `*.base`;
- CIDR with host bits set, e.g. `192.0.2.1/24` instead of `192.0.2.0/24`;
- testing window without a timezone, reversed start/end, or malformed timestamp.

Fix the data; do not bypass the guard.

### A host I expected is denied

Check the semantics:

- `domains` and `subdomains` are exact only. Listing `example.com` does not allow `api.example.com`.
- `*.example.com` allows `api.example.com` and `a.b.example.com`, but not `example.com` itself. Add the base separately if needed.
- Trailing root dots are normalized; `example.com.attacker.test` is not in `example.com`.
- Excluded hosts/paths win over allowed entries.
- A path prefix matches on `/`, not arbitrary strings: `/api` allows `/api` and `/api/v1`, not `/apix`.
- A hostname does not inherit an IP/CIDR scope by DNS resolution.
- Percent-encoded paths are normalized repeatedly; `/api/%2e%2e/admin` becomes `/admin` and may hit exclusions or fall outside `/api`.

### A redirect is denied

Correct. Each redirect destination must pass the same gates. Validate the `Location` with the guard and do not follow redirects blindly with `curl -L`, browser automation, or proxies. A protocol-relative URL, scheme change, or host change is a new destination. If the chain is legitimate, the program must include the destination or the redirect must stay inside the original scope.

### URLs with Unicode hosts

IDNs are converted with the standard IDNA codec. If your scope lists the Unicode name, it is normalized too. If the script reports invalid IDNA, use the ASCII `xn--` form only after confirming the actual hostname and scope.

## 4. Redaction and HAR analysis

### `refusing to overwrite the original evidence file`

The output path resolves to the input path. Choose a new output file under `evidence/` (for example `evidence/E-001-response.txt`). The redactor intentionally has no in-place mode.

### `output already exists (use --force to replace)`

The destination already exists. Pick a new filename or pass `--force` if you intend to replace that derivative. `--force` never permits overwriting the input.

### `input is not valid JSON`

You used `--mode json` or a `.json`/`.har` extension on non-JSON content. Use `--mode text` for plain text, or fix the JSON. HAR files must be valid JSON with a `log.entries` list.

### Redactor said zero matches but I think there is a secret

The redactor is heuristic. It may miss:

- custom token formats not matching known patterns;
- a secret in prose without a sensitive key name;
- encoded/encrypted blobs;
- secrets in images, PDFs, or binary files;
- split/multi-line tokens.

Inspect the file manually. Do not share it because the tool reported zero. Add a local custom check if your program has a unique token format.

### HAR analysis omitted a body or field

Raw body text is intentionally never emitted. Body parameter names are extracted where possible, but unusual content types may not be parsed. Headers are metadata, not bodies. If you need a specific request body in evidence, capture a minimal sanitized excerpt separately with manual review.

### HAR summary still contains a token

Check whether it is in:

- a path segment with an unrecognized format (paths are not treated like query values);
- a non-sensitive query parameter (use `--redact-all-values`);
- a custom header whose value does not match a token pattern (review and remove manually);
- a JSON body field name (field names are shown to describe parameters; they may be sensitive);
- source filename or creator string.

Do not share the summary until it is clean. Use `--redact-all-values` for maximum query/form redaction.

### `HAR exceeds ... byte safety limit` or entry limit

The tool refuses files over 100 MB or 100,000 entries. Split or filter the HAR locally using an approved tool, or inspect a reduced capture. Do not raise limits casually.

## 5. Evidence manifests

### Verification says files are changed, missing, or extra

- **Changed:** bytes differ from the manifest (content or size). Do not overwrite the old manifest to hide a change; determine why the file changed.
- **Missing:** a recorded file was removed or moved. Restore it or record why it was removed and regenerate the manifest.
- **Extra:** a new file exists under a recorded root. Include it in a new manifest if it belongs, or move it out of the evidence root.

### Verification fails even though I did not edit evidence

- Check that `--base-dir` points to the correct engagement root. Paths are relative to the base, not the manifest file's parent if you pass `--base-dir` explicitly.
- The manifest file itself is excluded only when verification can identify it; keep using the same manifest path or move it with the base tree.
- Some tools create metadata files (`.DS_Store`, thumbnails) inside evidence roots. Move them out or hash them intentionally; do not ignore extra files silently.
- Ensure no symlinks are present under hashed roots; the tool rejects them.

### `symlinks are not accepted in evidence`

The manifest tool refuses to hash through symlinks to prevent hidden files or loops. Replace symlinks with real files under the evidence root, or keep linked material outside the manifest tree.

### `path is outside base directory`

Inputs must resolve under `--base-dir`. Use `--base-dir` at a common parent. Do not use `..` to reach outside. Output can be outside the base, but its path is not included in the manifest.

### Manifest output exists

Pass `--output` to a new path or use `--force` to replace it. For an audit trail, keep the old manifest under a versioned name before regenerating.

## 6. Report validation

### `document must start with YAML frontmatter`

The file must start with a line containing `---`, followed by frontmatter, then another `---`. The validator does not accept frontmatter after a title or BOM-prefixed content. Save as UTF-8 without BOM.

### `frontmatter value for ... must be a JSON literal`

Values must be JSON-compatible YAML, for example:

```yaml
title: "A quoted title"
tags: ["one", "two"]
count: 3
validated_at: null
```

Unquoted ISO timestamps like `2027-01-01T10:00:00Z` are not JSON and are rejected. Quote timestamps:

```yaml
discovered_at: "2027-01-01T10:00:00Z"
validated_at: "2027-01-01T12:00:00Z"
```

### `H1 title must exactly match frontmatter title`

The first `# ` heading must match `title` exactly, including capitalization and punctuation. Do not prepend a finding ID in the H1 unless the frontmatter title includes it.

### `missing required section`

Use the exact H2 headings from the finding template. Headings inside fenced code blocks are ignored, and heading names are case-sensitive.

### `section is empty`

A section containing only an HTML comment is treated as empty. Write real content. HTML comments are ignored for emptiness but scanned for placeholder text.

### `status 'candidate' requires ...` / `cannot carry a severity rating`

Follow the evidence ladder:

- `theoretical`, `suspected`, `candidate`: `severity: "unrated"`, no `cvss`; `validated_at: null` for candidate and earlier statuses.
- `reproduced`: requires `validated_at` and evidence; may stay unrated or be rated, but is not allowed in final reports.
- `verified`: requires `validated_at`, evidence, medium/high confidence, rated severity.

`theoretical` and `suspected` must have `validated_at: null`. A `candidate` with a timestamp is contradictory in this model.

### `final reports accept only verified findings`

Either finish validation and promote the finding to `verified` with evidence, or keep the report as a draft (`report_status: "draft"`) and do not use `--final`. Do not edit status without evidence.

### `target is not in scope according to scope_reference`

For HTTP(S) targets, the validator runs an offline `ScopePolicy` check. Common causes:

- host/path isn't in `scope.json`;
- target includes a port or scheme not allowed;
- target path hits an exclusion after normalization;
- `scope_reference` points to a different or stale scope file.

Fix the scope record only if it is genuinely incomplete; do not widen it to make a finding pass.

### `scope_reference does not exist`

Paths are relative to `--base-dir`. Run the validator from the engagement root or pass `--base-dir`. Use `scope.json` (or its actual relative path), not an absolute path.

### `evidence file does not exist` / `does not match evidence_manifest`

- Confirm `evidence_refs` are relative to `--base-dir`, not to the finding file location.
- If a manifest is set, confirm every reference is listed in it and the raw bytes still match.
- Regenerate the manifest after legitimate evidence changes, then rerun validation.

### `possible unredacted secret material in ...`

The validator found a pattern such as an authorization header, cookie header, bearer token, JWT, API key, or provider token in the report or a referenced UTF-8 text evidence file. Replace it with `[REDACTED]` or a non-sensitive marker. Do not include the secret in the report even if it is "only a test" unless it is clearly a non-live fixture. Then regenerate the manifest because evidence bytes changed.

Note: if you edit evidence to remove a secret, the old manifest will no longer match. This is expected; regenerate and verify.

### `secret scan skipped for non-UTF-8 or unreadable evidence file` warning

Binary, image, PDF, or non-UTF-8 files are not scanned by `report_validator.py`. This is a warning, not validation. Inspect those files manually for secrets. No OCR is performed.

### `evidence_manifest is invalid`

Run the manifest verifier separately to see details:

```bash
python3 "$SKILL/scripts/evidence_manifest.py" --verify <manifest> --base-dir <base>
```

The finding's manifest reference must point to a valid manifest; an invalid manifest fails validation.

### `evidence file is not listed in evidence_manifest`

Regenerate the manifest after adding the evidence, or remove the stale manifest reference. The manifest must cover every reference when `evidence_manifest` is set.

### Validation passes but I am not sure the report is good

The validator checks structure and consistency, not truth or clarity. Do a human review with the checklist in the [report-writing reference](../.agents/skills/bughunt/references/report-writing.md): can a triager reproduce it, is impact demonstrated, are limitations honest, is anything sensitive left in screenshots or binaries?

## 7. Validation and development

### `validation failed: ... Python syntax error`

Read the file and line. Run:

```bash
python3 -m compileall -q .agents/skills/bughunt/scripts scripts tests
```

`compileall` writes `__pycache__`; clean it before committing or let `.gitignore` handle it.

### Tests fail after changing a template or rule

The validator tests assert exact section names, status rules, and template consistency. Update the template, validator code, tests, and docs together. Do not weaken tests to hide a real inconsistency.

### Broken Markdown link check

The validator resolves relative links against each Markdown file's directory and requires the target to exist inside the repository or skill directory. Anchors are not checked for existence, so confirm section anchors manually after renaming headings. Use relative paths, not machine-specific absolute paths.

### Secret scan flags a documentation example

Use clearly redacted markers (`[REDACTED]`) or synthetic values that do not match a live-token prefix. Long fake values beginning with known prefixes (for example `ghp_`, `AKIA`, `sk_live_`) will be treated as credentials even in tests and are excluded only under `tests/`. Avoid copying real-looking key formats into docs.

## 8. Still blocked?

Collect:

- the command you ran (without secrets);
- the script name and version (project `CHANGELOG.md` / skill metadata version);
- Python version and operating system;
- the exact error message;
- whether the issue reproduces with the bundled fictional example.

Then follow [SECURITY.md](../SECURITY.md) for security-sensitive issues or open a normal issue for bugs and documentation problems.
