# Tool integrations

Tools are optional instruments. bughunt works without any third-party security tool installed; its bundled Python scripts use only the standard library. A tool is used only when its specific capability answers a question better and more safely than manual inspection.

## 1. Tool use rules

1. **Detect before recommending.** Check availability locally and report what is actually installed. Never say "run Burp/Nuclei/Nmap" as if it must exist.
2. **Check the version and options.** Interfaces change. Read `--help`/`-h` for the installed version before relying on a flag. The examples here are conceptual and minimal; verify them.
3. **Gate network tools.** Any tool that can send network traffic requires a validated scope entry, the correct execution mode, and any required active-testing authorization. An offline tool can still be used on supplied files.
4. **Never install silently.** Do not download, package-install, clone, or auto-update tools as part of a task without explicit approval. Do not run setup scripts or third-party rule/template packs from untrusted sources.
5. **Do not run discovered third-party scripts** from a target, repository, or scanner output. Read them as data.
6. **Tools produce leads, not findings.** A scanner alert must pass the same validation and false-positive checks as any hypothesis.
7. **Respect limits.** Set low concurrency/rate, honor program rate limits and testing windows, and stop on instability or throttling.
8. **Protect data.** Tool output may contain secrets, cookies, or personal data. Store locally, redact with `scripts/redact_secrets.py`, and never paste raw output into chats or reports.
9. **Prefer the smallest toolchain.** curl + browser devtools + Python + jq covers many scopes. Install nothing just to "be thorough."

### Availability checks

Linux/macOS:

```bash
for tool in burp zaproxy nmap nuclei httpx subfinder amass katana ffuf curl jq semgrep gitleaks python3; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '%s: %s\n' "$tool" "$(command -v "$tool")"
  else
    printf '%s: not installed\n' "$tool"
  fi
done
```

Windows PowerShell:

```powershell
foreach ($tool in 'nmap','nuclei','httpx','subfinder','amass','katana','ffuf','curl','jq','semgrep','gitleaks','python') {
  $cmd = Get-Command $tool -ErrorAction SilentlyContinue
  if ($cmd) { "$tool: $($cmd.Source)" } else { "$tool: not installed" }
}
```

Command names vary by installation method (for example Burp/ZAP are usually GUI applications, and `httpx` may collide with the Python HTTP library). Confirm the right binary and display its version before use. Report the tool name and version actually used in the engagement log or reporting methodology.

## 2. Catalog summary

| Tool | Primary use | Network traffic | Active-testing authorization needed? | Offline alternative / note |
| --- | --- | --- | --- | --- |
| Burp Suite | Intercept, replay, compare, manually test web traffic | Yes, through browser/proxy and optional scanner | Yes for any request/scan beyond permitted passive review; scanner requires explicit approval | Browser devtools + curl |
| OWASP ZAP | Proxy, passive/active scanning, API testing | Yes | Yes for active scan/attacks; passive only on traffic you are authorized to generate | Devtools + manual review |
| Nmap | Host/port/service discovery | Yes, often intrusive | Yes; port scanning may be forbidden entirely | Supplied inventory or public documentation |
| Nuclei | Template-driven checks | Yes | Yes; templates can exploit/change state | Manual request based on a verified hypothesis |
| httpx (ProjectDiscovery) | HTTP probing and metadata collection | Yes | Yes for active probing; respect scope/rate | curl, browser |
| Subfinder | Passive subdomain enumeration via public sources | Yes (third-party APIs) | Program rules and third-party terms; outputs are leads, not authorized targets | Public certificate transparency, official docs |
| Amass | Passive/active attack-surface mapping | Yes; active modes much more intrusive | Yes; use passive mode only if allowed, never active enumeration by default | Public sources only |
| Katana | Web crawling/spidering | Yes | Yes; crawling sends requests and may trigger actions | Manual navigation, supplied sitemap |
| ffuf | Content/parameter fuzzing | Yes, high volume | Yes; often explicitly forbidden or rate-limited | Known routes from docs/client code, one manual check |
| curl | Single HTTP request/response inspection | Yes | Yes for any active request | Supplied HAR/response review |
| jq | Local JSON querying/transformation | No | No | Python `json` |
| Semgrep | Static analysis of source code | No with local rules; `--config auto` may fetch rules/telemetry | No for local files; ensure metrics/registry disabled where required | Manual code review, grep, Python AST |
| Gitleaks | Secret detection in local repos/files | No for `detect`/`dir` (local) | No | `redact_secrets.py` for post-capture text; manual search |
| Browser developer tools | Observe/modify your browser's requests, storage, DOM | Based on the pages you load | Follow scope/mode for any action you trigger; normal browsing of in-scope app under your account | Supplied HAR, screenshots |
| Python 3 | Custom local analysis and scripted requests | Only if your code makes requests | Yes if your script sends network requests | Standard library, bundled scripts |

## 3. Tool notes

### Burp Suite

- **What it does:** intercepting proxy, repeater, comparer, decoder, intruder, scanner (depending on edition), session handling, extensions.
- **When to use:** manual web/API testing where you need to inspect and modify requests, compare responses, or demonstrate a specific boundary crossing.
- **Input:** browser or client configured to use the proxy, an authorized target, researcher-owned accounts.
- **Output:** raw HTTP history, saved requests/responses, scan issues, reports.
- **Network/authorization:** yes. Intercepting your own navigation to an in-scope app is active traffic. Scanner/Intruder activity requires explicit permission and rate limits.
- **Limitations:** extensions may have vulnerabilities or call external services; scanner results have false positives; GUI availability differs on servers.
- **Safe operation:** bind the proxy to localhost, keep scope filters configured, do not run active scans automatically, avoid Intruder on production unless specifically allowed, scrub credentials from saved project files and exports, and turn off automatic upload/telemetry where possible.

### OWASP ZAP

- **What it does:** open-source intercepting proxy, passive scanner, active scanner, spider, fuzzer, API testing.
- **When to use:** manual proxy work or passive analysis when Burp is unavailable; authorized active scanning only.
- **Input:** target URL/API definition, authenticated session, scope configuration.
- **Output:** alerts with evidence, request/response history, reports.
- **Network/authorization:** yes. Passive scanning still requires you to send traffic; active scan/attack mode requires explicit active authorization.
- **Limitations:** alerts are heuristic; active scans can be destructive or noisy; add-ons vary in quality; automated login scripts need care.
- **Safe operation:** set low concurrency/rate, scope imports and excludes, disable active scan by default, do not use "attack" mode on production unnecessarily, redact alert evidence.

### Nmap

- **What it does:** network host, port, service, and version discovery, plus NSE scripts.
- **When to use:** only when the program explicitly permits network/service scanning and the hosts/ports are in scope, or in a lab.
- **Input:** hostnames/IPs/ranges explicitly in scope, port constraints, scan type.
- **Output:** host/port/service/version tables, script output.
- **Network/authorization:** yes, potentially intrusive and detectable. Port scanning may violate program rules even for in-scope hosts. NSE scripts are code and can be dangerous.
- **Limitations:** version detection is imprecise; firewalls/proxies distort results; UDP and aggressive scans are noisy; scripts can crash fragile services.
- **Safe operation:** avoid `-T4/-T5`, OS detection, default NSE scripts, or full-port sweeps on production unless explicitly authorized. Prefer targeted connect scans within stated ports. Never scan third-party infrastructure discovered via DNS/CNAME. Check cloud/provider policies.

### Nuclei

- **What it does:** runs YAML templates for checks ranging from benign fingerprinting to exploit-like requests.
- **When to use:** when the program permits template-based checks and a specific, reviewed template set answers a current hypothesis.
- **Input:** list of in-scope URLs, selected templates/tags, rate/concurrency settings, optional headers/auth.
- **Output:** JSON/JSONL findings with template ID, request/response, severity assigned by the template.
- **Network/authorization:** yes. Many templates send attack payloads or trigger state changes; active authorization is required. Even "info" templates send requests.
- **Limitations:** template severity is generic, not program severity; false positives; untrusted templates can execute arbitrary requests or be malicious; newer templates may be noisy or destructive.
- **Safe operation:** use a pinned local template set reviewed for safety, disable automatic template downloads unless approved, restrict to specific template IDs/tags, set low rate/concurrency, never run full template sets against production, and validate every result manually.

### httpx (ProjectDiscovery)

- **What it does:** fast HTTP probing for live hosts, titles, tech, TLS, status codes, and related metadata.
- **When to use:** permitted reconnaissance over a defined, in-scope host list to identify which assets respond.
- **Input:** host list (all in scope), ports/schemes, rate/concurrency, optional auth.
- **Output:** JSON/JSONL or text metadata per host.
- **Network/authorization:** yes. Probing sends requests; automated TLS/tech detection may be noisy and touches every host.
- **Limitations:** not a vulnerability scanner; missing hosts may be filtered rather than down; technology fingerprints are approximate; host discovery is not authorization.
- **Safe operation:** filter inputs through the scope list first, set low threads/rate, do not probe arbitrary ports, avoid internal IPs and third-party CNAME targets, store output locally and redact tokens/cookies.

### Subfinder

- **What it does:** passive subdomain enumeration from public sources such as certificate transparency, search engines, and passive DNS providers (depending on configuration).
- **When to use:** only if the program permits subdomain enumeration and public-source queries; to build a discovered-assets list, not an authorized list.
- **Input:** domain(s), source configuration/API keys, rate settings.
- **Output:** subdomain names.
- **Network/authorization:** queries third-party public sources, not the target directly (though some sources may resolve names). Still requires respecting program rules and provider terms; discovered hosts are not in scope until listed.
- **Limitations:** incomplete and sometimes stale; API keys may be required; results can include wildcard/third-party domains; may miss internal names.
- **Safe operation:** never auto-probe results; keep API keys out of shell history if possible, store outputs as untrusted leads, map each name to `scope.json` before any request.

### Amass

- **What it does:** attack-surface and DNS enumeration in passive and active modes, with graph output.
- **When to use:** rarely in bug bounty; only when enumeration is explicitly allowed and its mode fits. Prefer passive datasource mode if approved.
- **Input:** domain, mode, resolvers, wordlists/databases, scope settings.
- **Output:** subdomains, IPs, ASNs, relationships (varies by version/config).
- **Network/authorization:** yes; passive mode contacts third-party sources, active mode performs DNS resolution, zone walking, brute force, and certificate operations. Active mode needs explicit authorization; many programs forbid it.
- **Limitations:** heavy, time-consuming, configuration-dependent, noisy in active mode, can produce false attributions.
- **Safe operation:** do not run default active enumeration; check the exact input/output options for the installed version; use scope filters; never feed discovered hosts back as authorized targets.

### Katana

- **What it does:** crawls web applications for endpoints, forms, JavaScript references, and related URLs.
- **When to use:** after scope and mode gates, to enumerate application routes from a small set of authorized entry points when crawling is permitted.
- **Input:** seed URLs, scope regex/exclusions, depth, concurrency, optional headless mode/auth.
- **Output:** URLs, requests/responses, extracted endpoints/JS.
- **Network/authorization:** yes. Crawling sends requests and may click/trigger UI actions in headless mode (including state-changing actions). Active authorization is required.
- **Limitations:** SPAs and auth-gated routes may be missed or over-crawled; headless mode can trigger destructive form submissions; results include out-of-scope third-party links.
- **Safe operation:** low depth/concurrency, strict in-scope regex and exclusions, avoid form submission/headless unless explicitly authorized, re-check every discovered URL with the scope guard before requests, validate output locally.

### ffuf

- **What it does:** fast web fuzzing for paths, parameters, values, and virtual hosts using wordlists.
- **When to use:** only when the program allows content discovery/fuzzing and rates are explicit. Often the risk of noise and out-of-scope hits outweighs benefit.
- **Input:** request template, wordlist, filters/matchers, concurrency/rate, headers/cookies.
- **Output:** matched requests/responses.
- **Network/authorization:** yes, high-volume traffic. Active authorization and rate-limit compliance are essential.
- **Limitations:** wordlist quality drives results; false positives from soft 404s; can hit destructive GET endpoints or third-party hosts via Host header; noise.
- **Safe operation:** rate-limit hard, filter status/size/words, avoid authenticated state-changing endpoints, keep `Host` within scope, stop on WAF/rate limits/5xx, do not use huge wordlists without approval.

### curl

- **What it does:** sends one HTTP request and prints the response; supports headers, methods, cookies, redirects, and timing.
- **When to use:** precise manual validation of a single hypothesis, with full control over one variable.
- **Input:** URL (scope-checked), method, headers, body, optional auth taken from environment or a secure session variable.
- **Output:** status, headers, body (stdout/file).
- **Network/authorization:** yes for any request. An in-scope URL still needs the correct mode/operation confirmation.
- **Limitations:** client behavior may differ from browsers (cookies, redirects, TLS, HTTP/2); `-L` follows redirects that may leave scope; shell history/process lists can leak arguments; `-k` disables TLS verification.
- **Safe operation:** do not use `-L` without checking each destination; avoid embedding secrets directly in the command line (use a protected config/netrc/env or shell variable without echo), save output to a local file and redact before sharing, set timeouts, limit response size, and never use it against unapproved targets. If a redirect is returned, stop and validate the `Location` with `scope_guard.py --location` before following.

### jq

- **What it does:** filters and transforms JSON locally.
- **When to use:** extracting endpoint/parameter metadata, summarizing scanner JSON, selecting relevant fields.
- **Input:** local JSON file or pipeline output.
- **Output:** filtered JSON/text.
- **Network/authorization:** no.
- **Limitations:** `jq` programs can perform file reads via some builtins and malformed filters confuse output; large JSON can be slow. It does not redact data.
- **Safe operation:** process redacted/local copies; never print whole HARs or credential fields; pipe outputs into files with restricted permissions; review before sharing.

### Semgrep

- **What it does:** pattern-based static analysis for many languages using rules.
- **When to use:** offline source review for candidate sinks, authz patterns, secrets, and framework-specific rules; triage all results manually.
- **Input:** local code path, rule files/configs.
- **Output:** findings with file/line/rule/message or JSON/SARIF.
- **Network/authorization:** local analysis itself is offline, but `--config auto` may use the Semgrep registry and metrics/telemetry. Use explicit local rules and disable metrics when policy requires.
- **Limitations:** rule coverage and false positives/negatives; cross-file data flow is limited without paid features/pro; minified or generated code is noisy; no runtime proof.
- **Safe operation:** run on a copy or read-only tree, use pinned local rule files, avoid sending proprietary source to external services, review rules before running, and do not treat matches as findings.

### Gitleaks

- **What it does:** detects hardcoded secrets in Git repositories and directories using regex/entropy rules.
- **When to use:** offline secret review of supplied repositories or artifacts; also verify your evidence directory does not contain credentials before sharing.
- **Input:** local repo/directory, optional config/baseline.
- **Output:** findings with rule, file, line, commit; JSON/SARIF.
- **Network/authorization:** local detection is offline; do not use modes that fetch remote repositories.
- **Limitations:** false positives/negatives; encoded or split secrets may be missed; reports contain the secret values and must be handled as sensitive evidence.
- **Safe operation:** run locally on copies, keep reports in protected storage, never validate detected credentials, redact with `redact_secrets.py` before sharing, and rotate through the program's process rather than using the secret.

### Browser developer tools

- **What it does:** shows requests/responses, headers, cookies, storage, console, DOM, sources, WebSocket frames, and performance.
- **When to use:** first choice for understanding a web app with your own account, capturing sanitized evidence, and validating client-side behavior.
- **Input:** an in-scope page/application, researcher-owned account, browser profile.
- **Output:** network logs, HAR exports, screenshots, console output, DOM inspection.
- **Network/authorization:** reflects your browser activity; requests you send or modify are subject to mode/scope. Passive viewing of pages you are authorized to access is normally compatible with `passive` only if the program permits that browsing for research; active probes need active gates.
- **Limitations:** browser caching/service workers can hide server behavior; devtools overrides are client-side and not proof; HAR exports include secrets and full bodies; source maps can mislead.
- **Safe operation:** use a clean profile, preserve logs only for owned accounts, export and immediately redact HARs, disable preserving console logs across navigation when handling tokens, avoid third-party extensions, and don't trigger dangerous UI actions.

### Python 3 (standard library)

- **What it does:** custom local parsing, analysis, test harnesses, and (only when intended) HTTP requests using standard library modules.
- **When to use:** deterministic transformations, HAR/log parsing, comparing JSON, generating manifests, and reproducible request scripts where curl/browser is insufficient.
- **Input:** local files, supplied data, explicitly in-scope URLs for request scripts.
- **Output:** depends on the script; keep deterministic and log inputs/outputs.
- **Network/authorization:** bundled bughunt scripts make no network requests. Your own scripts may; treat any network call as active/passive traffic requiring matching gates and limits.
- **Limitations:** standard library APIs do not replicate browser behavior; `urllib` redirect handling can leave scope; certificate verification must stay enabled; custom scripts can contain bugs.
- **Safe operation:** pin inputs, disable automatic redirects or check each hop, set timeouts and low request counts, never hardcode credentials, keep secrets in protected environment variables/password managers, and reread your script before running it.

## 4. Choosing manual testing over a tool

Manual testing is usually better when:

- The question is about business logic, role boundaries, ownership, or a single state transition.
- You need to understand why a response differs, not collect more URLs.
- Automation would send high-volume or destructive requests.
- The target is production and the program limits methods or rates.
- A browser/client behavior (CORS, cookies, DOM XSS, WebSocket) is central.
- The tool would need installs, templates, or credentials not already authorized.

Use a tool when it directly reduces uncertainty with bounded impact: curl for one exact request, jq for reading JSON, Semgrep for candidate code patterns, Gitleaks for local secret review, browser devtools for real client behavior, or Burp/ZAP for careful request comparison.

## 5. Reporting tool use

In notes or methodology, record:

- Tool name and version actually used.
- Exact command or configuration summary (without secrets).
- Inputs (in-scope asset list/rule set) and rate/concurrency.
- Output artifacts and where they are stored.
- Which findings were manually validated.
- Any tool output that was treated only as a lead.
