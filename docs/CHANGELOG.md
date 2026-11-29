# Changelog

## [0.2.0] — 2026-11-29
### Added
- Resumable chunked uploads (`/api/v1/uploads`): 5 MB chunks, out-of-order and idempotent, resume after interruption,
  plan limit checked before any bytes are accepted, assembled files go through the identical ingest/security pipeline;
  stale sessions purged hourly. The SPA uses it automatically for files > 20 MB with per-chunk retry.
- Browser E2E flows (`tests/e2e`) for editors, batch and the signature workflow.
- Billing: quote endpoint; prorated upgrades with invoice credit line; configurable per-currency tax (`TAX_RATES`);
  downgrades scheduled for period end (applied by `metastudio:expire-subscriptions`); dunning/lifecycle emails and
  in-app notices (`BillingAlert`); billing page confirmation dialog with breakdown and scheduled-change notice.
### Fixed
- Downgrades were blocked when no payment gateway was configured (UI and validation).
- Signature detail page crashed on object-valued audit details; job steps marked `done` now render as complete.

## [0.1.0] — 2026-11-29 — Foundation release
### Added
- Processing service (FastAPI) with 102 operations: metadata (extract/edit/remove/compare/copy/export/schema),
  PDF (organise, overlays, annotations, text editing, forms, flatten, repair, compress, linearise, analyse, protect,
  unlock, security inspection, verified redaction, info, thumbnails, compare), conversions (Office↔PDF,
  images→PDF, PDF→DOCX/XLSX/PPTX/images/text/Markdown/JSON/CSV/HTML/PDF-A, Office↔Office), image studio, media
  studio, OCR, AI studio (Anthropic SDK + OpenAI-compatible adapter), forensics, electronic & PAdES digital signatures.
- 78 real-file engine tests.
- Laravel 13 backend: Sanctum SPA auth, 2FA, RBAC, organisations & invitations, secure uploads, tool registry
  (102 tools), jobs with encrypted payloads & retries, batches with ZIP+CSV report, metadata profiles, signed
  downloads, signature request workflow with audit trail, public API with API keys/rate limits/sandbox/OpenAPI,
  webhooks with HMAC signatures and SSRF protection, billing (Paystack, Stripe, invoices, credit ledger & packs),
  admin (analytics, users, tools, plans, AI providers, settings, audit, payments, announcements, support), retention
  and account-deletion jobs, Horizon.
- 44 feature tests + end-to-end integration test; verified on SQLite and MariaDB.
- React 19 SPA: landing, searchable tool directory, 102 tool pages with specialised editors (metadata viewer/editor,
  PDF organiser/editor/redaction/signing/forms, AI chat, image crop), dashboard, files, history, batch studio, signature
  workflows incl. public signer page, developer centre, organisation, billing, settings (2FA, export, deletion), support,
  full admin area; dark mode; WCAG-oriented components; 28 Vitest tests; Playwright E2E against the live stack.
- Docker/Compose/Nginx deployment configuration; complete documentation set.
