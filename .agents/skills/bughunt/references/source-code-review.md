# Source-code review

Source review supports `offline` research. It can create strong hypotheses, but code reading alone does not prove the deployed application is exploitable. Keep the distinction: a suspicious code path is `suspected` or `candidate` until runtime behavior is validated within scope, unless the delivered artifact itself is the subject of the finding (for example, an openly published secret or a shipped client bundle).

## 1. Establish what the code is

Record before reading deeply:

- Repository/project name, commit or version, branch, and whether it matches the deployed target.
- Application type: web, API, SPA, mobile backend, worker, CLI, library, infrastructure.
- Languages, frameworks, major dependencies, package managers, build/deploy files.
- Entry points: routers, controllers, GraphQL schemas, message consumers, cron jobs, CLI commands, lambdas/functions.
- Trust boundaries: public internet, authenticated user, admin, tenant, internal service, database, third-party integration, browser/mobile client.
- Scope: which code paths correspond to in-scope assets. Out-of-scope repositories or services stay notes only.
- Supplied context: architecture docs, threat model, issue description, changelog, deployment config.

If the code version does not match production, label conclusions accordingly. A vulnerability fixed in the deployed build is not a live finding.

## 2. Review sequence

1. **Map entry points.** List routes and handlers with method, authentication requirement, input shape, and handler function. Use framework route files, generated route lists, OpenAPI/GraphQL schema, or a language-aware index rather than broad grep alone.
2. **Trace data flow from entry to sensitive sink.** Follow parameters, body fields, headers, cookies, path segments, queue messages, uploaded files, and URLs. Note transformations, validation, and encoding along the way.
3. **Trace identity and authorization.** Find how the principal is derived (session, token middleware, API gateway headers), then where ownership/tenant/role checks occur relative to the database query or action. Look for routes that skip middleware or handlers that call a shared data function without policy.
4. **Trace state changes.** Identify transactions, locks, atomic updates, idempotency, queues, and multi-step operations. Look for check-then-act gaps, missing unique constraints, and retries.
5. **Inspect boundary configurations.** CORS, CSP, cookie attributes, redirect URI validation, JWT verification, webhook signatures, SSRF protections, upload handling, template configuration, cloud policies.
6. **Check secrets and history.** Search only the supplied repository for committed credentials, private keys, tokens, and CI secrets. Do not validate them. Check `.env` examples, test fixtures, docs, build logs, and Git history if supplied.
7. **Confirm with tests or safe runtime checks.** Write a local unit test or trace through framework behavior to confirm the code path. Then decide whether an authorized runtime validation is safe and in scope.

Move efficiently: start from high-risk entry points and sensitive actions, not from generic pattern hits.

## 3. Common source-to-sink patterns

| Weakness | Typical sources | Typical dangerous sinks / conditions | Questions to resolve |
| --- | --- | --- | --- |
| SQL injection | query/body/path/header | string-built SQL, unsafe ORDER BY/table names, raw ORM fragments | Is a parameter binding used? Can user input reach structure? |
| Command injection | filenames, URLs, integration inputs | shell exec with string interpolation, CLI wrappers | Is an argument array used? Is input allowlisted? |
| SSRF | URL fields, webhook settings, import features | server-side HTTP client, URL fetch, parser fetching remote resources | Is destination allowlisted, IP-pinned, and redirect-safe? |
| Path traversal | filenames, keys, template names | `open`, file send/download, archive extract, static file join | Is path canonicalized and constrained to a base directory? |
| SSTI | template names/content, rendered messages | template engine render with user data as template | Are templates developer-controlled? Is data passed as context only? |
| XSS | stored/reflected text, rich content | HTML rendering, unsafe DOM sinks, sanitization bypass | Is context-aware encoding applied at output? Is sanitizer correct for context? |
| Authz gap | object IDs, tenant IDs, role fields | repository lookup without owner predicate, raw update, GraphQL resolver | Where is the caller's tenant/role checked? Is it enforced on every route/method? |
| Mass assignment | JSON body mapped to model/DTO | ORM update/create, model binding, GraphQL inputs | Is there an explicit allowlist of writable fields? |
| Deserialization | cookies, tokens, queue/body data | native deserialize, YAML/XML object mapping | Is data integrity authenticated? Are types allowlisted? |
| CSRF | cookie-auth state changes | missing token/Origin checks, GET mutations | Is `SameSite` sufficient for the flow? Is a token validated server-side? |
| Open redirect | return/next/redirect params | untrusted `Location` header | Is a signed mapping or exact allowlist used? |
| Secret exposure | config, env, client bundles, CI | committed keys, public env variables, logs | Is the value live, what can it do, and who can read it? |
| IaC misconfiguration | variables, policies, module defaults | public ACL, wildcard IAM, open security group | What guardrails or external policies apply? |

A pattern match is a lead. Trace whether validation, framework defaults, middleware, or infrastructure controls neutralize it.

## 4. Authorization review in depth

For every handler that reads or mutates an object:

- How is the current principal established? Is it verified from a trusted token/session, or asserted by a header/body/local storage?
- What scope does the principal carry? User ID, tenant/org ID, roles, scopes, plan, ownership relationships.
- Where is the object fetched? Is ownership part of the query predicate, or checked after fetching?
- Are nested resources authorized against the same principal, or only the top-level resource?
- Do list, detail, search, export, bulk, and GraphQL resolvers use the same policy function?
- Can fields like `owner_id`, `tenant_id`, `role`, `is_admin`, `price`, `status` be written by the caller?
- Are admin/staff functions guarded by role checks on the server for every method?
- Are background jobs and webhooks re-establishing context, or trusting queued user input without checks?

A robust pattern is a single policy or scoped data-access layer used everywhere. A risky pattern is per-route ad hoc checks, middleware lists that differ across routers, or client-supplied tenant identifiers.

When you find a missing check, still ask whether another layer enforces it (database row-level security, API gateway policy, serializer restriction). Document what you checked.

## 5. Framework-specific starting points

Use framework knowledge, not blind patterns.

- **Django**: URL patterns and views/viewsets, DRF permissions and serializers, `get_queryset` filtering, `fields = "__all__"`, template autoescaping, `raw()`/`extra()`/`RawSQL`, `mark_safe`, settings for cookies/CORS/hosts.
- **Rails**: routes, controllers and `before_action` filters, strong parameters (`permit`), Pundit/CanCanCan policies, ActiveRecord interpolation, ERB escaping/`raw`/`html_safe`, CSRF settings.
- **Express/Node**: router middleware ordering, auth middleware applied per route, object lookups by `req.params.id`, mass assignment via `Object.assign`/`req.body`, template engines, child_process, SSRF-capable fetch, JWT verification options.
- **Spring**: security filter chains and `@PreAuthorize`, repositories/queries, SpEL injection, Jackson polymorphic typing, view/template rendering, actuator exposure.
- **Laravel/PHP**: routes and middleware groups, policies/gates, `$fillable`/`$guarded`, raw query expressions, Blade escaping, unserialize, file handling, debug mode.
- **GraphQL**: schema/resolvers, global vs field authorization, input types, batching/aliases, introspection, depth/complexity limits, dataloader context.
- **Frontend SPAs**: API endpoints and versions, client-side role/price checks, postMessage handlers, `innerHTML`/template sinks, token storage, source maps.
- **Mobile**: API hosts and versions, deep links, WebViews, embedded keys, certificate handling, local storage of tokens.
- **Infrastructure**: Terraform/CloudFormation state and plans, Kubernetes RBAC and NetworkPolicies, Dockerfiles, CI pipelines, IAM policies.

## 6. Secrets in repositories

Search for:

- Cloud keys, private keys, service-account files, database URLs, API tokens, signing secrets, webhook secrets.
- `.env` files, CI config variables echoed in scripts, Docker build args, mobile app config, public JavaScript.
- Git history and deleted files if history is supplied; a secret removed from HEAD may remain in history.

Rules:

- Do not use, test, or rotate a discovered credential.
- Note the type, location, exposure channel, and potential capability. Redact the value in notes and reports using `scripts/redact_secrets.py`.
- Public client identifiers (OAuth client IDs, publishable keys) are not automatically secrets; check provider semantics and server-side restrictions.
- If the secret is live and sensitive, follow the program's urgent disclosure process.

## 7. Infrastructure-as-code review

For Terraform, CloudFormation, Kubernetes, Helm, and CI workflows:

- Identify the resource being created and its public exposure defaults.
- Check access control blocks: bucket policies/ACLs, security groups, ingress rules, IAM trust policies, RBAC role bindings, function triggers, database network access.
- Check encryption, logging, and secret handling; distinguish hardening gaps from exploitable weaknesses.
- Check variable defaults and environment-specific overrides; a secure module can be made public by a caller.
- Look for state files or plan output containing secrets.
- State which configuration is deployed versus merely present in the repository.

Do not run `terraform apply`, `kubectl apply`, deployment scripts, or untrusted build hooks as part of review.

## 8. From code to finding

A code-only issue is usually `suspected` or `candidate`. To reach `reproduced` or `verified`:

- Confirm the deployed version contains the path.
- Validate runtime behavior within the authorized mode, if possible safely.
- Or, when the finding is about the published artifact itself (open-source package, SDK, IaC template), state the scope and evidence basis precisely.

Finding evidence for source review can include a minimal code excerpt with file path and line numbers, a call trace, local test output, configuration snippet, commit/version, and explanation of compensating controls checked. Redact secrets and personal data. Do not paste large proprietary files.

## 9. Review checklist

- [ ] Version/commit and deployment relationship recorded.
- [ ] Entry points and trust boundaries mapped.
- [ ] Identity derivation and authorization checks traced for each candidate.
- [ ] Framework and infrastructure mitigations considered.
- [ ] Compensating controls checked and documented.
- [ ] No discovered secrets used or reproduced in full.
- [ ] Code evidence is minimal, referenced, and redacted.
- [ ] Runtime validation, if not done, is listed as a limitation.
