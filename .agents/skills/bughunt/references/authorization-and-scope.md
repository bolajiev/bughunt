# Authorization and scope

This reference defines bughunt's authorization model, scope document, and fail-closed guard. The guard is a gate, not a substitute for reading the program rules.

## 1. What counts as authorization

Active testing requires evidence that the asset owner permits this research on this asset under stated conditions. Acceptable records include a current published bug bounty or vulnerability disclosure policy that clearly covers the asset and activity, a signed engagement letter or statement of work, a written private-program authorization, or an explicitly designated lab environment.

The following do **not** establish authorization:

- A public website, login page, API, certificate, or search-engine result.
- A domain or IP that resolves to the target.
- A prior engagement on the same organization or a similar hostname.
- A user saying "I found this URL" or "test it for me" without stating authority.
- A scanner's finding, an exposed secret, or a discoverable subdomain.
- Another person's report or a program summary that may be outdated.
- `authorization.confirmed: true` typed into a file without a real record.

Record authorization in `scope.json`:

```json
{
  "authorization": {
    "confirmed": true,
    "confirmed_by": "Program owner name or published policy",
    "confirmed_at": "2026-01-01T12:00:00Z",
    "evidence": "Local path, URL, or engagement-document reference reviewed on 2026-01-01",
    "lab_environment": false
  }
}
```

For active modes, the guard requires `confirmed: true`, non-empty `confirmed_by`, a timezone-aware `confirmed_at`, and non-empty `evidence`. Lab mode also requires `lab_environment: true`. Missing or malformed fields fail closed.

Authorization can expire, be narrowed, or be withdrawn. Re-check scope and rules when an engagement resumes after a gap, when the program changes its policy, and whenever a new asset class is considered.

## 2. Execution modes

| Mode | Network activity | Required gates | Intended use |
| --- | --- | --- | --- |
| `offline` | None | None. The guard always returns `permitted: false` and may be used only to inspect whether a URL is in scope. | Source review, HAR analysis, log review, report edits, hypothesis writing |
| `passive` | Non-intrusive research only, where program rules allow it | In-scope asset, allowed category (default `reconnaissance`), testing window | Public documentation, supplied artifacts, reviewing explicitly public information without probes |
| `active-safe` | Minimal-impact validation against the confirmed target | All passive gates plus complete authorization, explicit operation, `--operation-confirmed`, and allowed category | Reproducing a specific hypothesis with researcher-owned data |
| `lab` | Exercises against a designated intentionally vulnerable environment | Active-safe gates plus `lab_environment: true` | Local training targets and explicitly designated lab systems |

Rules of interpretation:

- "Unknown" authorization means active testing is disabled.
- The mode is chosen per operation, not once per engagement. A completed intake does not authorize every test.
- A `passive` result never implies that active testing is allowed.
- If a task needs an active probe and any gate is missing, stop and state which gate is missing.
- Do not reinterpret an active test as "passive" to avoid a gate.

## 3. Scope document reference

The scope file is JSON, versioned by `schema_version`. Start from `assets/templates/scope.json`. Unknown fields are ignored by the guard, but should be documented in `testing.notes` or `engagement.notes` rather than added silently.

### `engagement`

- `name` — engagement label.
- `type` — descriptive: `bug-bounty`, `private-program`, `penetration-test`, or `lab`.
- `notes` — free-text rules context. Notes do not grant permissions; they explain them.

### `authorization`

Fields described in section 1. The guard treats a non-boolean `confirmed` or `lab_environment` as a schema error. A `true` value with missing supporting fields is denied with reasons.

### `targets`

| Field | Type | Meaning |
| --- | --- | --- |
| `domains` | array of hostnames | Exact host matches, usually apex domains. Listing `example.com` does **not** include subdomains. |
| `subdomains` | array of hostnames | Explicit exact subdomain matches, for example `api.example.com`. Only that name, not its descendants. |
| `wildcard_domains` | array of `*.base` | Matches any subdomain at any depth below `base`. Does **not** match `base` itself. Base must contain at least two labels. |
| `ip_addresses` | array of IP strings | Exact IP matches after canonicalization. IPv4-mapped IPv6 is canonicalized to IPv4. |
| `cidr_ranges` | array of CIDRs | Strict, canonical CIDR ranges. Host bits set (for example `198.51.100.1/24`) are rejected. |
| `excluded_domains` | array of host or `*.base` | Always wins over any allowed host match. |
| `excluded_ips` | array of IP strings | Always wins over IP/CIDR matches. |
| `excluded_cidrs` | array of CIDRs | Always wins over IP/CIDR matches. |
| `protocols` | non-empty array | Required. Supported: `http`, `https`, `ws`, `wss`. |
| `ports` | non-empty integer array | Required. Explicit ports, 1–65535. Default ports are checked too (443 for `https`/`wss`, 80 for `http`/`ws`). |
| `paths` | non-empty array | Required. Allowed path prefixes; use `["/"]` to allow all paths. |
| `excluded_paths` | array | Always wins. `/admin` excludes `/admin` and `/admin/...` but not `/administrator`. |
| `testing_windows` | array of objects | Each has timezone-aware ISO-8601 `start` and `end`, with `start < end`. If the list is empty, no schedule restriction is configured. |

### `testing`

- `allowed_categories` — categories the program permits, for example `reconnaissance`, `authorization`, `authentication`, `injection`, `business-logic`, `client-side`, `api`, `cloud-configuration`, `source-review`.
- `forbidden_categories` — always wins over the allowed list. Add category names that match program prohibitions, including a dedicated category for any disallowed high-risk testing.
- `rate_limits` — informational object; the guard does not throttle tools. Its presence is a reminder, not enforcement.
- `notes` — additional constraints.

## 4. Matching semantics

The guard never uses raw substring matching. The following rules are enforced.

### Hostnames

- Hostnames are lowercased, Unicode-normalized, converted with IDNA, and stripped of a trailing root dot before comparison.
- Invalid labels, empty labels, whitespace, percent signs, and ambiguous numeric hosts such as `2130706433` or `127.1` are rejected.
- Exact entries match only the identical hostname. `api.example.com` is not covered by `example.com`.
- A wildcard `*.example.com` matches `x.example.com` and `a.b.example.com`; it does not match `example.com`, `example.com.attacker.test`, `badexample.com`, or `notexample.com`.
- An excluded hostname or wildcard is checked before allowed entries and always denies.
- A hostname is not compared to IP ranges by resolving it. DNS resolution can change, and the guard makes no network requests. If an IP is in scope, use that IP as the target or have the program confirm the hostname explicitly.

### IP addresses and CIDRs

- Addresses are parsed with the standard `ipaddress` parser; malformed forms are rejected.
- IPv4-mapped IPv6 addresses are compared as their IPv4 address.
- Excluded exact IPs and excluded CIDRs take precedence.

### URLs and paths

- Supported schemes are `http`, `https`, `ws`, and `wss`. Other schemes, missing hosts, malformed IPv6, invalid ports, userinfo (`user:pass@host`), backslashes, control characters, and leading/trailing whitespace are rejected.
- Fragments are removed from the normalized URL and do not affect scope.
- The effective port is the explicit port, or the scheme default.
- Paths are percent-decoded iteratively (up to the convergence limit), backslashes become separators, duplicate slashes are collapsed, and dot segments (`.`, `..`) are resolved. A path still changing after the limit is rejected rather than guessed.
- Allowed and excluded paths are segment-aware prefixes after normalization. `/api` allows `/api` and `/api/v1`, not `/apix`. Excluded paths are checked first.
- Query strings do not affect path matching. Scope is not a data-classification control; a path allowance does not authorize extracting arbitrary data.

### Protocols, ports, and categories

- The scheme must be in `targets.protocols`; the effective port must be in `targets.ports`.
- For `passive`, a missing category defaults to `reconnaissance`. For active modes, a category is required.
- Forbidden categories deny before allowed categories are considered.
- Invalid category formats are rejected.

### Testing windows

- Timestamps must include an offset or `Z`. The guard compares the current UTC time against each window and permits the target if it lies within at least one.
- The guard takes no `--at` override, so a caller cannot spoof the current time through the CLI.
- An empty window list means no restriction was configured. If the program publishes hours, record them; otherwise the absence of a configured window does not create one.

## 5. Redirects

Do not assume a redirect stays in scope. Validate every `Location` value before following it.

```bash
python3 scripts/scope_guard.py --scope scope.json --mode active-safe \
  --category authorization --operation "Check post-login redirect" --operation-confirmed \
  --url https://example.com/login --location /account
```

The guard resolves one `Location` against the source URL using standard URL joining and evaluates the destination with the same mode, category, and gates. It does not make an HTTP request and does not follow a chain. For a chain, validate each successive destination separately with the same mode and gates. Protocol-relative locations (`//host/path`), absolute URLs, path traversal, and scheme changes are handled as new destinations, not trusted because they came from an in-scope response.

If a redirect reaches an unlisted host, excluded path, disallowed scheme, or disallowed port, stop. Do not follow it manually. If a redirect points to third-party infrastructure, testing that destination is out of scope unless it is explicitly listed.

## 6. Running the guard

```bash
# Passive check
python3 scripts/scope_guard.py --scope scope.json --mode passive \
  --url https://app.example.com/

# Active-safe check. ALL of these conditions are required for exit code 0.
python3 scripts/scope_guard.py --scope scope.json --mode active-safe \
  --category authorization \
  --operation "Compare two researcher-owned order objects" \
  --operation-confirmed \
  --url https://api.example.com/v1/orders/1001

# Lab check
python3 scripts/scope_guard.py --scope scope.json --mode lab \
  --category injection --operation "Run the local SQL injection exercise" \
  --operation-confirmed --url http://127.0.0.1:8080/login

# Redirect destination check
python3 scripts/scope_guard.py --scope scope.json --mode passive \
  --url https://example.com/login --location https://example.com/account
```

Exit codes:

- `0` — permitted in the requested mode.
- `1` — denied. Inspect `reasons`; the first denied scope condition is a stop condition.
- `2` — scope file or URL parsing error, or usage error. Treat as denied.

JSON output includes the normalized URL, host, port, path, mode, category, `in_scope`, `permitted`, and reasons. `in_scope: true` with `permitted: false` means the asset passes asset matching but a mode, authorization, category, operation, or window gate failed. `offline` always returns `permitted: false`, even for in-scope URLs.

The guard validates one URL per process; it also exposes `ScopePolicy.evaluate()` and `ScopePolicy.evaluate_redirect()` for local scripts. Do not wrap it in a loop that ignores denied results.

## 7. Fail-closed behavior

The following are denied or rejected by design:

- A missing or malformed scope file.
- A scope with no protocols, ports, or paths.
- A host only reachable through an unlisted subdomain, port, or scheme.
- Any excluded host or path, even if another entry allows it.
- Active testing with unconfirmed or incomplete authorization.
- Active testing without a named category, operation description, and operation confirmation.
- Lab mode without a designated lab environment.
- A time outside all configured testing windows.
- A redirect to any destination that fails the same checks.
- A URL the parser cannot normalize unambiguously.

## 8. Limitations

The guard is a strong pre-flight check, not a proof of safety.

- It performs no DNS resolution and cannot detect DNS rebinding, wildcard DNS, CNAMEs, or a hostname resolving to an out-of-scope IP. Validate infrastructure separately and avoid rebinding-prone tests unless explicitly authorized.
- It evaluates one redirect at a time and uses Python's URL joining; client and server URL parsers can differ. Do not rely on parser differentials.
- Wildcard bases are syntactic. It does not consult the Public Suffix List, so `*.co.uk` is structurally accepted if the base has two labels. Only list wildcard bases the program explicitly grants.
- It does not enforce rate limits, method allowlists, account rules, data handling, or forbidden vulnerability classes beyond category names. These remain researcher obligations.
- It cannot detect authorization fraud. A `confirmed: true` record is only as trustworthy as the person or source that supplied it.
- Query parameter values and HTTP methods are outside scope matching. Program rules may restrict them.
- URL normalization can reject unusual but legitimate paths; treat rejection as a prompt to ask the program, not to bypass the guard.
- The testing window uses the local system clock. Keep it accurate and timezone-aware.

When a limitation matters to the next test, stop and ask the program owner or user for a safe, explicit resolution.
