# Development Roadmap

Status legend: ✅ done (tested) · 🟡 partial · ⬜ not started. Detailed per-module status: DEVELOPMENT_PROGRESS.md.

| Phase | Scope | Status |
|---|---|---|
| 1 Foundation | Structure, frameworks, DB, auth, roles, organisations, dashboard API, upload infra, storage, orchestration, queues, basic admin | ✅ |
| 2 Metadata Studio | Extraction, viewer, editor, removal, GPS, comparison, reports, batch | ✅ |
| 3 PDF management | Merge, split, organise, rotate, crop, extract, delete, insert, flatten, repair, numbering, watermarks | ✅ |
| 4 PDF editor & conversion | Annotations, text/image insertion, existing-text editing, forms, Office↔PDF, images↔PDF | ✅ (fidelity limits documented) |
| 5 Optimisation & security | Compression, protection, encryption, redaction, e-signatures, digital signatures, verification, audit trails | ✅ (no TSA/LTV yet) |
| 6 Image & media | All listed operations | ✅ (AI bg-removal optional) |
| 7 AI Studio | OCR, summary, Q&A, translation, extraction, classification, contract, compare, reports, PII | ✅ (needs provider key) |
| 8 Batch & API | Batch studio, public API, webhooks, OpenAPI | ✅ |
| 9 Commercialisation | Plans, gateways, credits, invoices, enterprise orgs | 🟡 proration, tax, dunning emails, PDF invoices |
| 10 Production readiness | Security tests, functional/integration tests, docs, deployment config | 🟡 load tests, pen test, CI image builds, restore drill |

## Next priorities
1. CI pipeline building and scanning images; staging environment; Playwright E2E across the SPA.
2. S3-compatible object storage driver (presigned uploads/downloads, lifecycle rules). *(Chunked resumable uploads: done.)*
3. RFC 3161 timestamping + LTV for digital signatures; configurable trust roots.
4. Billing: per-region tax rules, PDF invoices, customer portal. *(Proration, flat tax rates, scheduled downgrades and dunning emails: done.)*
5. Server-Sent Events for job progress; per-operation queue routing to dedicated processing pools.
6. Commercial licences (Artifex) or engine replacement; OpenStreetMap tile provider.
7. Load testing (k6) and capacity model; gVisor sandboxing for the processing tier.
