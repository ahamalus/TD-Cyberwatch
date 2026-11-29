# System Architecture

## 1. Existing-system assessment (start of project)
The repository (`TD-Cyberwatch`) contained only a two-line README. There was no application code, database,
dependencies or deployment configuration to preserve, so the recommended architecture was implemented from scratch.
Engines available on the build host were verified individually (ExifTool 12, qpdf 11, Ghostscript 10, Poppler,
Tesseract 5, LibreOffice 24.2, FFmpeg 6.1, MediaInfo, PHP 8.3, Python 3.13, Node 22, Redis 7, MariaDB).

## 2. Logical architecture
```
                        ┌──────────── Cloudflare / LB (TLS, WAF, CDN for /assets) ────────────┐
                        │                                                                       │
 Browser ── HTTPS ──▶  Nginx ──┬── /            → React SPA (static, hashed assets)
                               ├── /api, /sanctum → PHP-FPM (Laravel 13)  ──┐
                               └── /horizon     → Laravel (admin-gated)     │
                                                                            │  MySQL 8 (tenancy, jobs, billing, audit)
                                                                            ├─ Redis (sessions, cache, queues, rate limits)
                                                                            │
                     Horizon workers (high/default/low queues) ─────────────┤
                       RunProcessingJob ── HTTP + bearer ──▶ Processing service (FastAPI, internal network only)
                                                              ├─ ExifTool · pikepdf/qpdf · PyMuPDF · Ghostscript
                                                              ├─ LibreOffice · FFmpeg/FFprobe · Tesseract · Pillow
                                                              ├─ mutagen · python-docx/openpyxl/python-pptx · pyHanko
                                                              └─ AI provider adapter (Anthropic SDK / OpenAI-compatible)
                       Shared storage volume (uploads/, results/, archives/) ◀── both tiers, path-confined
                     Scheduler: retention purge, stuck-job reaper, subscription expiry, account deletion
                     ClamAV clamd: INSTREAM scan on upload
```

## 3. Components
| Component | Responsibility | Scaling |
|---|---|---|
| SPA (`frontend/`) | All UI; talks only to `/api/v1` on the same origin | CDN / any static host |
| Laravel app (`backend/`) | AuthN/Z, tenancy, validation, quotas, file ingest, job orchestration, billing, admin, public API | Stateless PHP-FPM behind LB |
| Horizon workers | Execute `RunProcessingJob`, `DeliverWebhook`; priority queues by plan | Horizontal (auto-balance) |
| Processing service (`processing/`) | Every file operation; validation of inputs/outputs; no DB access | Horizontal; separate hosts; sandboxed |
| MySQL | System of record | Managed / replicas |
| Redis | Sessions, cache, queues, rate limiting | Managed / sentinel |
| Shared storage | Private file storage (never web-served) | NFS/EFS, or S3 via a mounted gateway (see roadmap) |

## 4. Processing orchestration (job lifecycle)
`pending → validating → queued → processing → verifying → completed | failed | cancelled | expired`

1. Upload: size check by plan → content detection → executable/script rejection → ClamAV → SHA-256 →
   move to `uploads/YYYY/MM/DD/<uuid>/original.<ext>` (no user-controlled path components) → `files` row with
   retention `expires_at`.
2. `POST /jobs`: tool lookup (registry + admin overrides) → file count/format check → param schema validation →
   plan/daily quota/credit authorisation → `processing_jobs` row (secrets stripped) → encrypted queue payload.
3. Worker: calls `POST /v1/run` with storage-relative paths; the service re-detects formats, enforces limits,
   runs the engine with timeouts/rlimits, validates outputs (non-empty, detected type, SHA-256) and returns
   classified errors.
4. Finalise (transaction): outputs registered as new `files` (realpath confinement check), `processing_results`,
   `file_versions` for modifications, structured metadata persisted, credits debited, usage recorded, webhooks
   and notifications dispatched.
5. Retries: transient codes (`engine_unreachable`, `engine_timeout`, `internal_error`, `ai_rate_limited`…) retry
   with 10 s / 60 s / 180 s backoff; user errors fail immediately; stuck jobs are reaped after 30 min; Horizon
   failed-job store acts as the dead-letter queue (pruned after 30 days).

## 5. Key design decisions
* **Two-tier processing** (Laravel orchestrates, Python executes): best-in-class libraries for files live in
  Python/native land; PHP stays responsible for business rules. Communication is a single authenticated
  endpoint with storage-relative paths, so tiers scale independently.
* **Registry-driven tools**: `config/tools.php` defines all 102 tools once; the API, OpenAPI document, plan gating
  and the frontend's generic tool pages derive from it. Admins override availability/plan/credits at runtime.
* **Same-origin SPA + Sanctum cookies**: avoids bearer tokens in browser storage (XSS exfiltration).
* **Honest outcomes**: operations return verification data (`verification.fields`, `verified_unrecoverable`,
  `improved`) and `warnings`/`limitations`; unconfigured integrations return explicit errors.
* **Extensible metadata model**: JSON groups + per-field rows + searchable core columns.

## 6. Module map (requirement → implementation)
| Module | Backend tools (registry slugs) | Processing ops |
|---|---|---|
| 1 Metadata | metadata-viewer/editor/remover, gps-remover, metadata-compare/copy/export | `metadata.*` |
| 2 PDF management | merge/split/organize/remove/extract/rotate/crop/duplicate/insert-blank/insert-pdf/flatten/repair/images-to-pdf/page-numbers/header-footer/watermark/background/stamp/optimize-web | `pdf.*`, `convert.images_to_pdf` |
| 3 PDF editor | pdf-editor (annotate), edit-pdf-text, add-text-pdf, fill/create forms, compare-pdf | `pdf.annotate`, `pdf.edit_text`, `pdf.add_text`, `pdf.form_fields`, `pdf.create_form`, `pdf.compare` |
| 4 Conversion | word/excel/powerpoint/html→pdf, pdf→word/excel/pptx/jpg/png/text/markdown/json/csv/html/pdfa, office-convert | `convert.*` |
| 5 Optimisation | compress-pdf, optimize-web, pdf-size-analysis, repair-pdf | `pdf.compress`, `pdf.linearize`, `pdf.analyze`, `pdf.repair` |
| 6 Security & signatures | protect/unlock/redact/security-inspect, sign-pdf, digital-sign-pdf, verify-signatures, signature requests | `pdf.protect/unlock/redact/security_inspect/sign_*/verify_signatures` |
| 7 Document studio | document-inspector, extract text/images/tables/worksheets/slides, slides-to-images, compare-documents | `document.*` |
| 8 Image studio | compress/resize/crop/convert/rotate/watermark/remove-background/enhance/thumbnail/analysis/compare | `image.*` |
| 9 Media studio | media-inspector, extract-audio, convert-audio/video, compress-video, frames, thumbnail, streams, artwork, compare | `media.*` |
| 10 AI studio | ocr-pdf/image, ai-summarize/chat/translate/extract/classify/contract/missing-info/compare/report, entity-extraction, sensitive-scan | `ocr.*`, `ai.*` |
| 11 Forensics | hash-generator, file-analysis (evidence report), integrity-check, duplicate-finder | `forensics.*` |
| 12 Batch | `/api/v1/batches` (+ ZIP + CSV report) | per-file jobs |
| 13 Accounts/workspaces | auth, 2FA, profile, export, deletion, organisations, invitations, roles | — |
| 14 API/developer | `/api/public/v1`, API keys, rate limits, webhooks, OpenAPI | — |
| 15 Billing | plans, subscriptions, Paystack/Stripe, invoices, credit ledger & packs | — |
| 16 Administration | `/api/v1/admin/*`, Horizon | — |
