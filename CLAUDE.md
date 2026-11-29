# CLAUDE.md — TrustData MetaStudio permanent project instructions

> One Platform. Every File Operation. Complete Document Intelligence.

Read this file before changing anything. It is the contract for all contributors (human or AI).

## 1. Product objectives
TrustData MetaStudio is a commercial, multi-tenant SaaS for file intelligence: metadata viewing/editing/removal,
PDF organisation/editing/conversion/optimisation/security, document, image and media processing, AI document
intelligence, forensics, batch processing, a public API, billing and administration. It must be **genuinely
functional, secure and honest**: no simulated results, no placeholder data, no buttons without real actions.

## 2. Architecture (see docs/SYSTEM_ARCHITECTURE.md)
```
frontend/    React 19 + TypeScript + Vite + Tailwind + TanStack Query + Zustand + pdf.js   (SPA, same origin as API)
backend/     Laravel 13 (PHP 8.3) — REST API, auth (Sanctum SPA cookies), RBAC, tenancy, jobs, billing, admin
processing/  Python 3.12 FastAPI — every file operation (ExifTool, pikepdf/qpdf, PyMuPDF, Ghostscript,
             LibreOffice, FFmpeg, Tesseract, Pillow, mutagen, pyHanko, Anthropic SDK). Internal only.
docker/      Dockerfiles + Nginx config;  docker-compose.yml at repo root
docs/        All architecture/security/API/testing/deployment documentation
```
Flow: SPA → `POST /api/v1/files` (secure ingest to shared volume) → `POST /api/v1/jobs` → Redis queue (Horizon)
→ `RunProcessingJob` → `POST processing:/v1/run` (bearer token, storage-relative paths) → outputs registered as
new files → SPA polls `GET /api/v1/jobs/{uuid}` → signed, expiring download link.

## 3. Non-negotiable rules
1. Never fake functionality, simulate success, hard-code outputs or show placeholder metadata.
2. Never overwrite or modify an original upload. Every operation writes new files.
3. Never trust client MIME types or extensions — detect by content (`FileTypeDetector` / `detect.py`).
4. Never execute uploaded content. Subprocesses use argument lists (never a shell), timeouts and rlimits.
5. Never persist secrets (document passwords, certificate passwords, API keys). Tool params flagged `secret`
   are stripped before saving; the queued job payload is encrypted (`ShouldBeEncrypted`). AI/provider keys are
   encrypted at rest and write-only in the admin API.
6. Never expose storage paths or public URLs to originals. Downloads use signed, expiring routes; previews are
   session-authenticated, `nosniff` and CSP-sandboxed.
7. Every processing operation must be covered by a test that uses a **real file** and **independently re-reads
   the output** (e.g. re-run ExifTool after a metadata edit; re-extract text after redaction).
8. Report limitations honestly (operation `warnings`/`limitations`, KNOWN_LIMITATIONS.md). Never silently
   substitute a simpler feature. Unconfigured integrations (AI, payment gateways, ClamAV) must say so.
9. Do not claim legal validity for signatures or that metadata proves authenticity/authorship/time.
10. Update docs (this file, DEVELOPMENT_PROGRESS.md, CHANGELOG.md, KNOWN_LIMITATIONS.md) with every change.

## 4. Coding conventions
**PHP/Laravel**: PSR-12; strict typing where practical; thin controllers, logic in `app/Services`; user-facing
errors via `App\Exceptions\ApiException(message, code, status)`; JSON shapes via `App\Http\Present`; validate every
input with `$request->validate()` or `ToolRegistry::validateParams()`; models use `$guarded = ['id']`, UUIDs for
anything exposed (`HasUuid`); route keys are UUIDs, never numeric ids (admin user ids excepted).
**Python**: type hints; operations are functions decorated with `@op("domain.action", accepts=…)` in
`processing/app/ops/*.py`, receive a `Context`, write only via `ctx.output(name)`, raise `InvalidInput`,
`UnsupportedFormat`, `ProcessingError` etc. with clear user-facing messages; return JSON-serialisable dicts.
**TypeScript/React**: functional components, strict TS, server state in TanStack Query, auth/UI state in Zustand,
API access only through `src/lib/api.ts`, types in `src/lib/types.ts` mirroring docs/API_DOCUMENTATION.md.

## 5. Naming conventions
* Tool slugs: kebab-case (`compress-pdf`). Operations: `domain.snake_action` (`pdf.compress`).
* Error codes: snake_case (`plan_required`, `password_required`, `quota_exceeded`).
* DB tables: plural snake_case; pivots `a_b`; timestamps `*_at`; money in minor units `*_minor`.
* Files: PHP classes PascalCase; Python modules snake_case; React components PascalCase `.tsx`.

## 6. Adding a tool (checklist)
1. Implement the operation in `processing/app/ops/<domain>.py` with real engines; add a real-file test in
   `processing/tests/` that re-reads the output.
2. Register the tool in `backend/config/tools.php` (name, category, operation, accepts, plan, credits, params with
   `secret: true` for passwords, `ui` hint if a special editor is needed).
3. `JobTest::test_every_registry_operation_exists_in_processing_service` must pass.
4. If it needs a specialised UI, add the `ui` variant in the frontend tool page; otherwise the generic ParamForm renders it.
5. Document it (API docs auto-include it via OpenAPI; update DEVELOPMENT_PROGRESS.md).

## 7. Security requirements (see docs/SECURITY_ARCHITECTURE.md)
Sanctum SPA cookies + CSRF; 2FA (TOTP + single-use hashed recovery codes); rate limits (auth, uploads, jobs,
public API per plan); RBAC (`role` middleware, organisation roles); tenant isolation via `StoredFile::visibleTo`
and ownership checks on every query; SSRF guard (`SafeUrl`) for outbound user URLs; CSV/XLSX formula-injection
guards; path confinement on both sides (Laravel `registerOutput` realpath check, Python `resolve_inside`);
decompression-bomb and page-count limits; processing container read-only, no capabilities, internal network.

## 8. Testing requirements (see docs/TESTING_STRATEGY.md)
* `cd processing && python3 -m pytest -q` — real-file engine tests (must stay green).
* `cd backend && php artisan test` — feature tests (SQLite) ; also run against MySQL/MariaDB before release.
* `tests/Integration` — real end-to-end with the processing service running on :8199.
* `cd frontend && npm run build && npm test`.
A feature is not "VERIFIED" in DEVELOPMENT_PROGRESS.md until its tests pass.

## 9. Database rules (see docs/DATABASE_DESIGN.md)
Migrations only (never edit a released migration — add a new one). Foreign keys with explicit on-delete
behaviour; index every foreign key and every column used for filtering. Metadata uses the extensible model
(`file_metadata` core searchable columns + JSON groups + `metadata_fields` rows), never one column per tag.
Credits are an immutable ledger (`processing_credits.balance_after`). Soft deletes for files, users,
organisations, workspaces. Wrap multi-row writes in transactions.

## 10. API rules (see docs/API_DOCUMENTATION.md)
Versioned prefixes (`/api/v1`, `/api/public/v1`); JSON error shape `{message, code, errors?}`; 202 for queued
work; pagination `{data, meta}`; never expose internal operation names, storage paths or numeric ids publicly;
OpenAPI spec generated from the registry (`App\Support\OpenApiSpec`). Breaking changes require a new version.

## 11. Frontend standards (see docs/UI_UX_GUIDELINES.md)
Premium, calm, original TrustData design; light theme primary + dark mode; WCAG 2.2 AA (labels, focus rings,
keyboard alternatives to drag-and-drop, aria-live job status, reduced motion). No fake data on any screen.
Render editable controls only for fields the backend schema says are writable.

## 12. Error handling
Processing errors are classified (`invalid_input`, `unsupported_format`, `password_required`, `engine_timeout`,
`engine_unavailable`, `verification_failed`, `not_configured`…). Transient engine errors retry with backoff (3
attempts); user errors fail immediately with an actionable message; unexpected exceptions are logged server-side
and shown generically. Never leak stack traces, paths or secrets to clients.

## 13. Documentation standards
Markdown in `docs/`; keep API_DOCUMENTATION.md in sync with routes; record every session in
DEVELOPMENT_PROGRESS.md (completed work, files, DB changes, tests, issues, next tasks) and CHANGELOG.md.

## 14. Deployment requirements (see docs/DEPLOYMENT_GUIDE.md)
Linux hosts (Ubuntu LTS), Nginx in front, PHP-FPM app + Horizon workers + scheduler, separate sandboxed processing
hosts, MySQL 8, Redis, shared/object storage, ClamAV, HTTPS via Cloudflare/LB. Shared hosting (cPanel) is not
adequate for the processing tier. Secrets via environment / secret manager, never committed.
