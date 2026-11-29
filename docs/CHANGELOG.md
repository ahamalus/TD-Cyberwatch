# Changelog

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
