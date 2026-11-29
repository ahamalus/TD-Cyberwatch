# Development Progress

Statuses: NOT STARTED · IN PROGRESS · IMPLEMENTED · TESTING · VERIFIED · BLOCKED.
"VERIFIED" = covered by passing automated tests on real files (and, where noted, exercised in a browser).

## Session 1 — 2026-11-29

### Test results at end of session
| Suite | Result |
|---|---|
| Processing engine tests (`processing/tests`, real files) | **78 / 78 passed** |
| Backend feature tests (SQLite) | **44 / 44 passed** |
| Backend feature + end-to-end integration (MariaDB 10.11, live processing service) | **45 / 45 passed, 422 assertions** |
| Frontend (`npm run build` + Vitest) | **build clean, 28 / 28 passed** |
| Browser E2E (Playwright, live stack) | register → dashboard → Compress PDF run + real PDF download → Metadata Viewer (author + GPS map) → Remove Metadata → history → API key creation → admin login + all admin sections → billing/settings/organisation/signatures/batch/files/support pages → 360 px landing without overflow: **all passed, no failed API calls or page errors** |
| Docker image builds | **BLOCKED in sandbox** (Docker Hub 429 + no DNS egress for build containers) — CI workflow builds them |

### Module status
| # | Module | Status | Key files | Tests | Known limitations / outstanding |
|---|---|---|---|---|---|
| 1 | Metadata Intelligence (viewer, editor, removal, GPS, compare, copy, export, profiles) | VERIFIED | `processing/app/ops/metadata.py`, `ooxml.py`; `MetadataViewer.tsx`, `MetadataEditor.tsx` | test_metadata.py (19), Integration, browser | WAV/AAC/AVI/EPUB read-only; selective video tag removal not offered |
| 2 | PDF management & organisation | VERIFIED | `ops/pdf.py`; `PdfOrganizer.tsx` | test_pdf.py | Crop hides (does not delete) content — by design |
| 3 | PDF editor (annotations, text overlay, existing-text edit, forms, compare) | VERIFIED (engine + browser: textbox annotation applied and present in output) | `ops/pdf.py`; `PdfEditor.tsx`, `PdfForm.tsx` | test_pdf.py | Highlight by text search only; replacement text uses standard fonts; rotated pages may misplace UI-placed annotations |
| 4 | Conversion | VERIFIED | `ops/convert.py` | test_convert.py | Fidelity limits in KNOWN_LIMITATIONS |
| 5 | Optimisation | VERIFIED | `pdf.compress/linearize/analyze/repair` | test_pdf.py | — |
| 6 | Security & signatures | VERIFIED | `ops/pdf.py`, `ops/signatures.py`, `SignatureController.php`; `PdfRedact.tsx`, `PdfSign.tsx`, `SignPublic` page | test_pdf.py, SignatureWorkflowTest, Integration | No TSA/LTV; no legal-validity claims |
| 7 | Document studio | VERIFIED | `ops/documents.py` | test_forensics_docs_ai.py | — |
| 8 | Image studio | VERIFIED | `ops/image.py` | test_image_media.py | AI background removal needs optional rembg |
| 9 | Media studio | VERIFIED | `ops/media.py` | test_image_media.py | — |
| 10 | AI studio & OCR | VERIFIED (OCR, local entities/PII, provider contract with stub) / BLOCKED (live LLM calls: no API key in sandbox) | `ops/ai.py`, `ops/ocr.py`; `AiChat.tsx` | test_forensics_docs_ai.py | Requires Admin → AI provider with key |
| 11 | Forensics | VERIFIED | `ops/forensics.py` | test_forensics_docs_ai.py | — |
| 12 | Batch studio | VERIFIED (API + browser: 3-file batch, ZIP downloaded) | `JobService::createBatch`, `BatchController`; `BatchView.tsx` | JobTest | — |
| 13 | Accounts & workspaces (auth, 2FA, profile, export, deletion, organisations) | VERIFIED | `AuthController`, `AccountController`, `OrganisationController`; auth & settings pages | AuthTest, PlatformTest, browser | Multiple workspaces per org not exposed |
| 14 | API & developer centre | VERIFIED | `PublicApiController`, `AuthenticateApiKey`, `OpenApiSpec`, `DeveloperController`; `Developers.tsx` | PlatformTest, browser | — |
| 15 | Subscriptions & billing | VERIFIED (signed-webhook flows) / BLOCKED (live gateway checkout: no keys) | `Services/Billing/*`, `BillingController`; `Billing.tsx` | PlatformTest | No proration/tax/PDF invoices |
| 16 | Administration | VERIFIED (API) / exercised in browser | `AdminController`; `pages/admin/*` | PlatformTest, browser | — |
| — | Processing orchestration, security, retention | VERIFIED | `RunProcessingJob`, `FileIngestService`, `routes/console.php` | JobTest, FileSecurityTest, test_security.py | ClamAV not exercised in sandbox |
| — | Deployment | IMPLEMENTED | `docker/*`, `docker-compose.yml`, `.github/workflows/ci.yml` | `docker compose config` valid | Image builds pending in CI |

### Database changes
Initial schema: 5 domain migrations (tenancy/RBAC, files & processing, signatures, billing, platform) + Laravel
defaults + Sanctum → 53 tables on MySQL. Seeders: roles/permissions, five plans (USD + NGN), env-driven super admin.

### Issues found and fixed during testing (selection)
Keyword list replacement kept old IPTC values; GPS sign read from unsigned raw tag; verification group naming;
JS detection missed direct objects; PyMuPDF/pikepdf API constant mismatches; non-JSON-serialisable DPI values;
`User` in-memory defaults (status null → 403); relative signed download URLs; `env()` outside config; frontend↔backend
field-name mismatches (API key environment, admin tool fields, AI provider `enabled`, ticket statuses, signature
audit `event`, webhook `last_delivery_at`); job step `done` status not rendered as complete.

## Session 2 — browser verification of interactive editors
Playwright flows (`tests/e2e/editors.e2e.js`) against the live stack, verifying the downloaded outputs:
organiser keyboard reorder/delete (page order checked), PDF editor textbox (FreeText annotation content checked),
redaction (email absent, content kept), typed e-signature (signature text present), metadata editor (all changes
verified), batch of 3 PDFs (ZIP), signature request → public signer → completed with audit trail — **10/10 passed**.
Bug fixed: signature detail page crashed rendering object-valued audit details (now formatted key: value, hashes shortened).

## Session 2 (cont.) — chunked uploads
Added `ChunkedUploadService`, `ChunkedUploadController`, routes, hourly purge command; `FileIngestService::ingestPath()`
refactor (single pipeline). Tests: `ChunkedUploadTest` (2 tests: out-of-order + resume + wrong-size + idempotent retry +
SHA-256 equality; plan limit, cross-user isolation, executable rejected after assembly). Browser: 67 MB PDF uploaded as
14 chunks through the UI, stored SHA-256 identical to source, analysis job completed.

## Session 2 (cont.) — billing changes
Migration `add_scheduled_change_to_subscriptions`; `BillingService::quote()`, proration, tax, scheduled downgrades,
`BillingAlert` notification, `GET /billing/quote`, billing UI confirm dialog. Tests: `BillingChangeTest` 7/7. Browser:
downgrade Business → Starter scheduled through the UI with confirmation and notice. Bugs found by the browser test and
fixed: plan buttons disabled for downgrades without a gateway; checkout validation required a gateway for no-charge changes.

### Next tasks
1. Run CI on GitHub (image builds, MySQL suite) and fix anything environment-specific.
2. Configure an AI provider key in staging and run the AI tools live; configure Paystack/Stripe test keys and run checkout.
3. Run `tests/e2e` in CI against a docker-compose stack; add drag-and-drop and region-drawing variants.
4. Commercial licensing decision for PyMuPDF/Ghostscript.
5. Roadmap items in DEVELOPMENT_ROADMAP.md (S3 storage, chunked uploads, TSA/LTV, billing proration/tax, SSE).
