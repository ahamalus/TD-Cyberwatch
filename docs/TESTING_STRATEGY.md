# Testing Strategy

## Layers
| Layer | Tooling | Location | What it proves |
|---|---|---|---|
| Engine tests (real files) | pytest + FastAPI TestClient | `processing/tests` (78 tests) | Every operation runs on genuine fixtures generated with real engines; outputs are **re-read independently** (ExifTool/pikepdf/PyMuPDF/mutagen/ffprobe/python-docx); security controls (auth, traversal, bombs, disguised executables) |
| Backend feature tests | PHPUnit (Laravel) | `backend/tests/Feature` (44 tests) | Auth/2FA, RBAC, tenant isolation, upload security, quotas, credits, job lifecycle, batches, public API & rate limits, billing webhooks, organisations, signatures, admin, retention, account deletion |
| End-to-end integration | PHPUnit against the live processing service | `backend/tests/Integration` | API → queue → real engines → outputs → signed download; secrets never persisted; originals never modified |
| Frontend | Vitest + Testing Library; `tsc` type-check via `npm run build` | `frontend/src/**/*.test.tsx` | Param-form schema rendering, API error parsing, editor only shows writable fields |
| Database compatibility | Feature + integration suites on MariaDB/MySQL | CI | Migrations & queries portable beyond SQLite |

## Running
```bash
cd processing && python3 -m pytest -q
cd backend && php artisan test                     # SQLite in-memory
# integration (real engines)
MS_STORAGE_ROOT=/tmp/metastudio-test-storage MS_INTERNAL_TOKEN=test-token \
  uvicorn app.main:app --app-dir processing --port 8199 &
cd backend && php vendor/bin/phpunit --testsuite Integration
# MySQL
DB_CONNECTION=mysql DB_HOST=127.0.0.1 DB_DATABASE=metastudio_test DB_USERNAME=… DB_PASSWORD=… php vendor/bin/phpunit
cd frontend && npm run build && npm test
```

## Acceptance checklist per tool (from the product brief)
1 upload succeeds · 2 invalid files rejected · 3 correct type detected · 4 processing executes · 5 output generated ·
6 output opens · 7 output not corrupted · 8 errors handled · 9 download works · 10 retention rules applied.
Items 1–2, 9–10 are generic platform tests (FileSecurityTest, Integration); 3–8 are per-operation engine tests.

## Security tests included
Malicious filenames, disguised executables (PE header in `.pdf`), shell scripts, oversized files, path traversal in
inputs/outputs, decompression bombs, invalid internal tokens, cross-tenant access (web and API), tampered/expired
download links, forged payment webhooks, amount mismatch, SSRF targets (loopback, link-local metadata, private
ranges, credentials in URL), redaction recoverability, signature tamper detection, secrets-at-rest checks.

## Not yet automated (tracked in DEVELOPMENT_PROGRESS.md)
Load/performance testing (k6 scripts against staging), browser E2E (Playwright) across the SPA, backup-restore drill
automation, container image builds in CI (could not be verified in the build sandbox due to registry rate limits).
