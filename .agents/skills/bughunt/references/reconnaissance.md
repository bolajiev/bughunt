# Reconnaissance

Reconnaissance builds an accurate picture of what exists and how it is connected. It does not decide what is authorized: a discovered asset is a lead, not a permission.

## 1. Rules of engagement

- Check the mode before collecting anything from the network. `offline` means local artifacts only.
- Passive research still respects program rules, rate limits, and data-handling constraints.
- Prefer sources the organization intentionally publishes: documentation, developer portals, status pages, app stores, package registries, public repositories, and the application's own client code delivered to your browser.
- Do not run subdomain brute force, port scans, directory fuzzing, or broad crawling unless the program allows that method and the target assets are explicitly in scope. This reference describes collection and organization; it does not grant permission for active enumeration.
- Record provenance for every discovery: URL, source, timestamp, and whether it came from a document, a response, a certificate, or a guess.
- Never use credentials found during reconnaissance. Report accidental secret exposure through the program's prescribed channel without using the secret.

## 2. Sources and what they answer

| Source | Answers | Cautions |
| --- | --- | --- |
| Program page and policy | What is authorized, prohibited, limited, and rewarded | Read current rules; summaries may be stale |
| Main application and public pages | Product purpose, visible roles, account flows, support and legal pages | Public visibility is not permission to probe |
| Official developer documentation / API reference | Resources, methods, auth schemes, pagination, versioning, deprecation | Docs may describe older or planned behavior |
| OpenAPI/Swagger, GraphQL schema, SDKs, CLI docs | Endpoint shapes, object fields, enums, scopes | Downloaded schemas can include internal-only operations |
| Browser developer tools on your own session | Real requests, headers, cookies, storage, WebSocket frames, loaded scripts | Do not copy other users' data; sanitize tokens |
| Client JavaScript bundles and source maps | Routes, feature flags, API hosts, hidden parameters, client-side trust decisions | Minified code can mislead; verify behavior |
| Public repositories and changelogs | Architecture, framework versions, migration history, configuration defaults | Confirm the code matches the deployed target |
| Mobile app store listings and released clients | Deep links, API hosts, embedded configuration, auth redirect schemes | Respect terms; do not repackage or tamper with the app |
| Certificate transparency logs (public data) | Hostnames the organization has certificates for | A certificate name is a lead, not scope |
| DNS public records, mail records, text records | Ownership hints, third-party integrations, verification tokens | No zone transfers or brute force without explicit allowance |
| Status page, incident history, job postings, press | Technology, outages, recent migrations, scaling events | Treat as context, not proof of a vulnerable version |
| Public vulnerability disclosures and changelogs | Prior issues and fixed patterns worth rechecking | Do not assume a fix is complete or that a pattern still exists |

If a source is not public or provided, do not try to access it.

## 3. Build the inventory in layers

### Layer 1: authorized targets

Copy the exact allowed assets from `scope.json`: hosts, wildcards, IP ranges, protocols, ports, paths, and exclusions. Label this list **authorized**.

### Layer 2: discovered assets

Record every hostname, application, API, mobile client, integration, or repository found through permitted sources. Label it **discovered — not yet authorized**. For each item record:

- Identifier (URL, hostname, app identifier, repository path).
- Source and timestamp.
- Relationship to the primary application (same apex, CDN, identity provider, third-party SaaS).
- Evidence it serves the target organization (certificate, page content, official link).
- Scope status: authorized, excluded, out of scope, or unknown.
- Notes on technology or purpose.

Do not merge discovered and authorized lists. When a discovered host is needed for testing, ask whether the program covers it. If the answer is unknown, it remains out of scope.

### Layer 3: application structure

For each authorized web or API surface, capture:

- Entry points and routes (pages, API versions, GraphQL endpoint, WebSocket URLs, file upload, webhooks, callback URLs).
- Authentication and session mechanisms (cookie, bearer token, OAuth/OIDC, SSO, API key, mTLS).
- Roles and tenant model visible from your accounts and documentation.
- Client applications (web SPA, server-rendered pages, mobile, partner integrations).
- Object types and identifiers (users, teams, organizations, orders, files, invoices, messages).
- External integrations and redirect/callback destinations.

## 4. Client-side JavaScript review

Use the browser on your own account or supplied bundles. Useful questions:

- Which API base URLs, hosts, and version prefixes exist? Are some hosts not in the authorized list?
- What routes and feature flags are referenced? Which are gated only in the UI?
- How are tokens stored and attached? Are refresh tokens, API keys, or service credentials embedded where any client user can read them?
- What object identifiers, roles, tenant IDs, prices, or permission flags are chosen or displayed by the client?
- Which postMessage origins, redirect URIs, OAuth settings, or third-party scripts are trusted?
- Are source maps exposed? If so, they may reveal source paths and comments—useful for understanding, not proof of a vulnerability.

A client-side check is not a bypass. Hiding an admin menu or validating a price in JavaScript says nothing until the server behavior is tested within authorization.

## 5. Documentation and code review cues

When documentation or source is supplied, extract:

- Authentication and authorization flow descriptions and diagrams.
- API object relationships and ownership fields (owner, tenant, organization, account, role).
- Endpoints that accept object identifiers, bulk operations, file paths, URLs, templates, queries, or serialized data.
- State machines: draft → submitted → approved → paid → shipped, subscription status, invitation status.
- Admin and support functions, impersonation features, exports, and audit logging.
- Background jobs, queues, webhooks, and third-party callbacks.
- Deployment configuration, storage, IAM, and network boundaries.
- Recent migrations, feature flags, and deprecated versions.

## 6. Technology and version evidence

Collect version evidence only from what you can observe: response headers, static asset paths, public package manifests, documentation, status pages, or supplied source. Avoid invasive fingerprinting. A version string is a lead; vendor advisories and configuration determine whether it matters.

Record uncertainty. "Server header says X" is weaker than a supplied lockfile or an observed behavior.

## 7. Good reconnaissance output

A useful inventory has:

- A clear separation of authorized, discovered, excluded, and unknown assets.
- Sources for each item.
- A concise architecture sketch: browser/mobile client → edge → API → identity → data → integrations.
- The identities and tenants available for testing.
- A short list of promising areas with reasons, not yet vulnerabilities.

Example sketch:

```text
Web SPA (app.example.com)
  ├─ CDN / WAF
  ├─ API gateway (api.example.com, /v1 and /v2)
  │    ├─ identity service (OIDC issuer)
  │    ├─ orders service (tenant-scoped objects)
  │    ├─ file service (signed upload/download URLs)
  │    └─ admin service (staff-only routes)
  ├─ support tooling (support.example.com — discovered, not in scope)
  └─ integrations (email, payment, analytics)
```

## 8. What reconnaissance is not

- It is not scanning everything that resolves.
- It is not collecting personal data from public sources.
- It is not trying default credentials, hidden admin paths, or "just one" out-of-scope request.
- It is not a substitute for reading the program rules.
- It is not complete when every possible host is found; it is complete enough when the next hypotheses can be formed safely.

## 9. Hand-off to attack-surface analysis

For each promising authorized area, hand off:

- What was observed and where.
- Which user roles, objects, and boundaries interact there.
- What remains uncertain.
- The next safe question to ask.

If a discovered asset could change the risk picture but its scope is unknown, list it as a blocker or question for the program. Do not test it to resolve the ambiguity.
