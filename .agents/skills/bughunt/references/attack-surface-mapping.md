# Attack-surface mapping

An attack-surface map explains where trust, ownership, and control change. It turns an inventory of hosts and routes into a small set of reasoned research targets.

## 1. What to map

For every authorized application, API, or component, capture the following categories.

| Category | Questions | Examples |
| --- | --- | --- |
| Entry points | Where can input enter? | Pages, REST routes, GraphQL operations, WebSocket frames, file uploads, webhooks, OAuth callbacks, message queues, import jobs |
| Inputs and parameters | What is user-controlled? | Path IDs, query parameters, JSON fields, headers, cookies, filename, URL, template, sort/filter, pagination, batch arrays |
| Identities | Who can call? | Anonymous, registered user, invited guest, organization admin, tenant admin, support staff, service account, API key, OAuth client |
| Roles and permissions | What is each role allowed to do? | Read/write/delete, invite, export, change billing, manage keys, impersonate, approve |
| Authorization boundaries | Where should access be checked? | Object, property, function, tenant, organization, team, role, plan, ownership, environment |
| Sensitive operations | What matters if abused? | Payments, refunds, password/email changes, MFA reset, API key creation, exports, file access, admin actions, webhooks |
| Data ownership | Who owns each object and field? | User, team, tenant, organization, public, system; ownership transfer rules; shared/public visibility |
| Authentication flows | How does identity get established or changed? | Login, registration, recovery, invitation, SSO, OAuth linking, MFA enrollment, token refresh, logout |
| Session management | How is state carried? | Cookies, bearer tokens, refresh tokens, device sessions, API keys, "remember me", CSRF protection |
| Business processes | What sequences have invariants? | Checkout, coupon stacking, subscription change, seat counting, refunds, returns, approvals, publishing |
| Trust boundaries | Where does data or authority cross a boundary? | Browser→server, tenant→tenant, user→admin, app→internal service, server→third-party, job→queue |
| External integrations | Who else is involved? | Payment, email, SSO, storage, analytics, support desk, webhook consumers, cloud metadata and internal networks |
| Client surfaces | Where is logic or trust placed in the client? | Hidden fields, client-side price/role checks, postMessage listeners, CORS allowlists, redirect URIs |

## 2. Build a boundary table

For each operation that reads or changes sensitive state, write a row. The aim is not exhaustive documentation; it is to expose where the server must re-check a decision.

| Operation | Caller roles | Object / property | Required check | Observed behavior | Evidence |
| --- | --- | --- | --- | --- | --- |
| `GET /v1/invoices/{id}` | member of owning tenant; billing admin | invoice, line items | Caller's tenant equals invoice tenant; field-level masking for non-billing roles | Documented only; recheck with owned accounts | API docs; route observed in research account |
| `PATCH /v1/users/{id}` | account owner; admin | profile fields, role, tenant | Caller owns the profile or has admin scope; `role` and `tenant_id` are not mass-assignable | Role field present in response; write behavior unknown | Response sample |
| `POST /v1/coupons/redeem` | any buyer | coupon, cart, account | Coupon applicable to account/product; single-use state enforced atomically | UI checks only one coupon | Client JS |

Rows with missing "observed behavior" are hypotheses waiting for safe validation.

## 3. Data-flow and trust sketches

A simple sketch often reveals missing boundaries faster than a long list. Use text or Mermaid.

```mermaid
flowchart LR
  U[Browser or mobile client] -->|session cookie / bearer token| E[Edge and WAF]
  E --> G[API gateway]
  G --> A[Identity service]
  G --> O[Orders service]
  G --> F[File service]
  O --> D[(Tenant data store)]
  F --> S[(Object storage)]
  O -->|webhook with order id| W[Partner integration]
  A -.->|role and tenant claims| G
  T[Support console: discovered, scope unknown] -.-> O
```

Ask at every arrow:

- What identity and tenant information travels with the request?
- Is the value signed or merely asserted by the client?
- Does the downstream service re-check ownership, or trust a header or token claim?
- Can the caller choose a destination, callback, or identifier that changes where the data goes?
- Is the data cached, logged, exported, or sent to a third party?

Keep separate trust zones visually distinct: anonymous internet, authenticated user, other tenant, staff, internal services, third-party providers, and researcher-owned local infrastructure.

## 4. Object and role matrix

List object types and the roles that should touch them. Mark cells with allowed actions and the expected authorization check.

| Object | Owner | Same-tenant member | Tenant admin | Support staff | Anonymous |
| --- | --- | --- | --- | --- | --- |
| Profile | read/update own | read if public; otherwise no | organization-level only if policy says so | no direct access | public fields only |
| Invoice | read own | no | read all in tenant | break-glass, logged | no |
| File | read/write own | per sharing model | policy-dependent | no | signed-link rules |
| API key | create/revoke own | no | no access to secret | no | no |

The matrix is a hypothesis about intended behavior. Confirm each assumption from documentation or program owners before treating a deviation as a vulnerability.

For every cell that should be denied, ask whether the server actually enforces it for every route and method that reaches the same object. Common gaps arise between list and detail views, web and mobile APIs, REST and GraphQL, current and deprecated API versions, and normal versus bulk/export operations.

## 5. High-value patterns to look for

These are areas to reason about, not automatic findings.

- **Object identifiers in requests** combined with multi-tenant data and several roles.
- **Client-supplied authorization or ownership fields**: `tenant_id`, `role`, `is_admin`, `owner_id`, `price`, `status`, `approved`.
- **GraphQL**: single endpoint, nested object traversal, field-level data, introspection policy, query depth/complexity controls, persisted queries.
- **Bulk and export operations**: arrays of IDs, CSV/PDF exports, background jobs. Access checks are sometimes applied to the single-item route but not the batch route.
- **State transitions**: endpoints that assume a previous step happened; approvals, payment callbacks, cancellation, refunds, invitations.
- **Sharing and ownership transfer**: public links, team membership changes, transfer of files/projects, leaving a tenant, re-inviting an old address.
- **Authentication changes**: email change, password reset, MFA reset, session revocation, account linking, SSO enforcement.
- **URL fetching and callbacks**: webhook testers, import-from-URL, image proxies, PDF renderers, OAuth redirect URIs.
- **File handling**: upload validation, signed URL scope, filename/path handling, content-type trust, parser behavior.
- **Trusted headers and integrations**: identity headers, forwarded-host values, internal job metadata, third-party webhooks with weak verification.
- **Caching**: personalized data behind shared cache keys; unkeyed headers influencing responses.
- **Client-side trust**: hidden UI, CORS origin reflections, postMessage without origin checks, secrets in public bundles.
- **Cloud and deployment configuration** visible through supplied IaC or authorized configuration review: public buckets, broad roles, open security groups, unauthenticated management endpoints.

## 6. Prioritize the map

For each area, rate qualitatively:

- **Evidence:** observed behavior/code/documentation vs pure speculation.
- **Exposure:** anonymous, any registered user, role-limited, internal only.
- **Impact:** confidentiality, integrity, availability, financial, tenant isolation, account takeover. Note availability separately; DoS testing is not performed.
- **Testability within scope:** can a researcher-owned pair of accounts/objects settle it safely?
- **Risk of testing:** number of requests, state changes, chance of touching third-party data.

Pick one or two areas where a small test distinguishes "secure" from "vulnerable." Write the reasoning block from `research-workflow.md` for each. Do not spread across ten surfaces with no evidence.

## 7. Candidate output

A good Phase C hand-off contains:

1. **Context:** a one-paragraph architecture summary.
2. **Boundary table:** sensitive operations with expected checks and uncertainty.
3. **Prioritized hypotheses:** each with observation, boundary, preconditions, safest check, expected evidence, and stop conditions.
4. **Coverage gaps:** assets discovered but unauthorized, features not understood, roles unavailable for testing.
5. **Explicit non-goals:** out-of-scope or forbidden classes you will not test.

Stop and ask when the boundary itself is unclear. An inaccurate map of ownership or roles can turn a permitted test into an unauthorized comparison against real users.
