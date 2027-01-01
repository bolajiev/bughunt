---
record_type: "report"
report_id: "REPORT-NORTHWIND-001"
title: "Northwind Example Labs Fictional API Assessment"
engagement: "Northwind Example Labs — Fictional Private Program"
prepared_at: "2026-12-21T16:00:00Z"
report_status: "final"
finding_files: ["findings/BF-001.md"]
---

# Northwind Example Labs Fictional API Assessment

## Executive summary

The fictional assessment validated one high-severity authorization finding in the Northwind Example Labs invoice API. A member of one tenant could read an invoice owned by another tenant by changing the numeric identifier in the invoice detail request. The finding was reproduced with two researcher-owned test tenants and is documented in `findings/BF-001.md`. All names, hosts, accounts, requests, and responses in this example are invented for demonstration.

## Scope and authorization

The fictional program authorized manual, low-impact testing of `https://api.northwind.example` on port 443 under the `/v1` path prefix, excluding `/v1/admin` and `admin.northwind.example`. Authorization, rules, account ownership, and the request rate limit are recorded in `scope.json` and `engagement.json`. Testing used two researcher-owned test accounts, each a member of a separate tenant.

## Methodology

The attack surface was mapped from the fictional API documentation and researcher-owned sessions. Authorization hypotheses were limited to object ownership on invoice routes. The validated comparison used one baseline request for the caller's own invoice and one request for the other owned tenant's invoice. Requests and responses were sanitized, stored under `evidence/`, hashed in `manifest.json`, and validated with `report_validator.py --final`. No scanner or automated enumeration was used.

## Findings summary

| Finding | Title | Status | Severity | Affected asset |
| --- | --- | --- | --- | --- |
| BF-001 | Cross-tenant invoice read via numeric identifier at GET /v1/invoices/{id} | verified | high | https://api.northwind.example/v1/invoices/1001 |

## Limitations

The fictional engagement tested only two researcher-owned invoices. Bulk endpoints, write operations, enumeration feasibility, caching, and behavior under concurrency were not tested. The assessment is an example of the bughunt workflow; it does not describe a real organization or live system.
