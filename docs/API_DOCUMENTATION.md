# TrustData MetaStudio — API Documentation

Two API surfaces share the same domain model:

| Surface | Base path | Auth | Consumers |
|---|---|---|---|
| Application API | `/api/v1` | Sanctum **stateful SPA session** (httpOnly cookie + CSRF) | The MetaStudio web app |
| Public Developer API | `/api/public/v1` | `Authorization: Bearer tdms_live_…` / `tdms_test_…` API key | Customer integrations |

Machine-readable spec for the public API: `GET /api/public/v1/openapi.json` (OpenAPI 3.1), rendered at `/developers` in the web app.

## Conventions

* JSON everywhere (`Accept: application/json`). Timestamps are ISO-8601 UTC.
* Resources are addressed by **UUID**, never by numeric id.
* Collections: `{ "data": [...], "meta": { "current_page", "last_page", "per_page", "total" } }`.
* Single resources: `{ "data": {...} }`.
* Errors: `{ "message": "Human readable", "code": "machine_code", "errors": { "field": ["..."] } }` with HTTP status:
  `401 unauthenticated`, `403 forbidden | plan_required | email_unverified`, `404 not_found`, `409 conflict`,
  `413 file_too_large`, `415 unsupported_format`, `422 validation_failed`, `423 two_factor_required`,
  `429 quota_exceeded | rate_limited`, `503 tool_unavailable`.
* SPA requests must first call `GET /sanctum/csrf-cookie`, then send the `X-XSRF-TOKEN` header (value of the `XSRF-TOKEN` cookie, URL-decoded) with `credentials: 'include'`.

## Core resources

### File
```json
{ "uuid": "…", "name": "photo.jpg", "kind": "upload|result|thumbnail|preview", "size": 123456,
  "mime": "image/jpeg", "format": "jpeg", "family": "image|pdf|office|audio|video|text|archive|other",
  "extension_mismatch": false, "sha256": "…", "scan_status": "clean|not_scanned|infected|error",
  "parent_uuid": null, "job_uuid": null, "expires_at": "…", "created_at": "…",
  "preview_url": "/api/v1/files/{uuid}/preview"   // same-origin, session-authenticated; images/PDF/audio/video/text only
}
```

### Job
```json
{ "uuid": "…", "tool": "compress-pdf", "tool_name": "Compress PDF", "category": "pdf-optimise",
  "status": "pending|validating|queued|processing|verifying|completed|failed|cancelled|expired",
  "progress": 0-100, "source": "web|api|batch|signature", "batch_uuid": null,
  "params": { … secrets removed … },
  "result": { … operation-specific data … } | null,
  "warnings": ["…"], "error": { "code": "…", "message": "…" } | null,
  "inputs": [File], "outputs": [File], "steps": [{ "name", "status", "message", "started_at", "finished_at" }],
  "credits_charged": 1, "duration_ms": 1234, "created_at", "started_at", "finished_at" }
```
Poll `GET /api/v1/jobs/{uuid}` every ~1s until a terminal status (`completed|failed|cancelled|expired`).

### Tool (from the registry)
```json
{ "slug": "compress-pdf", "name": "Compress PDF", "category": "pdf-optimise", "icon": "shrink",
  "description": "…", "accepts": ["pdf"], "min_files": 1, "max_files": 1, "plan": "free", "credits": 1,
  "ui": "generic|metadata-viewer|metadata-editor|pdf-organizer|pdf-editor|pdf-redact|pdf-sign|pdf-form|ai-chat|image-crop",
  "popular": true, "ai": false, "related": ["…"], "authorisation_notice": false,
  "params": [{ "key", "label", "type": "text|textarea|number|select|boolean|color|pages|password|list|json|permissions|replacements",
               "options": [...], "default": …, "required": bool, "min", "max", "step", "help", "secret": bool, "show_if": {"key": value} }],
  "enabled": true, "allowed": true /* user's plan permits it */ }
```

## Application API (`/api/v1`)

### Public (no session)
| Method | Path | Body / query | Response |
|---|---|---|---|
| GET | `/tools` | — | `{ categories: {slug: {name, icon, description}}, tools: [Tool] }` |
| GET | `/tools/{slug}` | — | `{ data: Tool }` |
| GET | `/plans` | — | `{ data: [Plan] }` Plan: `{slug,name,description,tier,price_monthly,price_yearly,currency,prices,limits,features}` (prices in major units) |
| GET | `/status` | — | `{ processing: {status, engines}, ai_enabled }` |
| GET | `/announcements` | — | `{ data: [{title, body, level}] }` |

### Authentication
| Method | Path | Body | Response |
|---|---|---|---|
| POST | `/auth/register` | `name, email, password, password_confirmation` | `201 { user }` (session started, verification email sent) |
| POST | `/auth/login` | `email, password, remember?, code?` (TOTP or recovery code) | `{ user }` or `423 { code: "two_factor_required" }` |
| POST | `/auth/logout` | — | `204` |
| GET | `/auth/me` | — | `{ user }` |
| POST | `/auth/forgot-password` | `email` | `200` always (no account enumeration) |
| POST | `/auth/reset-password` | `token, email, password, password_confirmation` | `200` |
| POST | `/auth/email/resend` | — | `200` |
| GET | `/auth/verify-email/{id}/{hash}` | signed URL | redirect to `/dashboard?verified=1` |

`user`: `{ uuid?, id, name, email, role, email_verified, two_factor_enabled, locale, timezone, created_at,
plan: { slug, name, limits, features }, subscription_status, credits_balance, current_organisation: {uuid, name, role} | null,
organisations: [{uuid, name, role}], is_admin }`

### Files
| Method | Path | Notes |
|---|---|---|
| POST | `/files` | `multipart/form-data` field `file`; optional `workspace` uuid. Returns `201 { data: File }`. Size limit by plan → `413`. Executables/unknown → `415`. |
| POST | `/uploads` | **Resumable chunked upload** (recommended > 20 MB): `{ name, size }` → `201 { upload_id, chunk_size, total_chunks, received_chunks, complete }` (plan size limit enforced up front → `413`) |
| PUT | `/uploads/{id}/chunks/{index}` | raw body (`application/octet-stream`), exactly `chunk_size` bytes (last chunk: remainder); any order; idempotent |
| GET | `/uploads/{id}` | status for resuming (`received_chunks`) |
| POST | `/uploads/{id}/complete` | assembles and runs the full ingest pipeline → `201 { data: File }`; `409 upload_incomplete` with `missing_chunks` |
| DELETE | `/uploads/{id}` | abandon (also purged automatically after 24 h) |
| GET | `/files` | `?kind=upload|result&q=&format=&page=` |
| GET | `/files/{uuid}` | includes `metadata` summary when extracted, `versions` |
| DELETE | `/files/{uuid}` | soft delete + storage purge |
| POST | `/files/{uuid}/download-link` | `{ url, expires_at }` (signed, 15 min) |
| GET | `/files/{uuid}/preview` | inline stream for viewer (session auth) |
| GET | `/download/{uuid}?expires&signature` | the signed link; streams as attachment |

### Jobs & batches
| Method | Path | Body / notes |
|---|---|---|
| POST | `/jobs` | `{ tool, files: [uuid…], params: {} }` → `202 { data: Job }` |
| GET | `/jobs` | history `?tool=&status=&page=` |
| GET | `/jobs/{uuid}` | Job |
| POST | `/jobs/{uuid}/cancel` | only `pending|queued` |
| POST | `/jobs/{uuid}/retry` | only `failed` → new Job |
| POST | `/jobs/{uuid}/download-all` | `{ url }` ZIP of outputs |
| POST | `/batches` | `{ tool, files: [uuid…], params }` (one job per file; plan `batch_size` limit) → `202 { data: Batch }` |
| GET | `/batches`, `/batches/{uuid}` | Batch `{ uuid, tool, status, total_jobs, completed_jobs, failed_jobs, progress, jobs: [Job] }` |
| POST | `/batches/{uuid}/retry-failed`, `/batches/{uuid}/cancel`, `/batches/{uuid}/download` | download → `{ url }` ZIP + `report.csv` |

### Metadata profiles
`GET|POST /metadata-profiles`, `PUT|DELETE /metadata-profiles/{uuid}` — `{ name, type: edit|sanitise, set_fields, remove_fields, keep_fields, removal_mode }`

### Dashboard & account
| Method | Path | Response |
|---|---|---|
| GET | `/dashboard` | `{ usage: { jobs_today, daily_limit, credits_balance, monthly_credits, storage_bytes, files_count }, recent_jobs: [Job], recent_files: [File], top_tools: [{tool, count}] }` |
| GET | `/account/usage?days=30` | `{ series: [{date, jobs, credits}], by_tool: [{tool, count}] }` |
| PUT | `/account/profile` | `name, email, locale, timezone` |
| PUT | `/account/password` | `current_password, password, password_confirmation` |
| POST | `/account/two-factor` | → `{ secret, otpauth_url }` |
| POST | `/account/two-factor/confirm` | `code` → `{ recovery_codes: [...] }` (shown once) |
| DELETE | `/account/two-factor` | `password` |
| POST | `/account/export` | → `{ url }` ZIP of the user's data (JSON + files) |
| DELETE | `/account` | `password, confirm: "DELETE"` → account scheduled for deletion |
| GET | `/notifications`, POST `/notifications/read` | |

### Organisations & workspaces
| Method | Path | Notes |
|---|---|---|
| GET/POST | `/organisations` | create `{ name }` (Business plan+) |
| GET | `/organisations/{uuid}` | `{ data: { uuid, name, role, members: [{user_id, name, email, role}], invitations } }` |
| POST | `/organisations/{uuid}/invitations` | `{ email, role }` |
| PATCH/DELETE | `/organisations/{uuid}/members/{userId}` | `{ role }` |
| POST | `/organisations/{uuid}/switch` | sets current workspace context (`null` uuid → personal: `POST /organisations/personal/switch`) |
| POST | `/invitations/{token}/accept` | |
| GET | `/organisations/{uuid}/activity` | audit log for the organisation (admins) |

### Developer
`GET|POST /api-keys` (`{ name, environment: live|test }`; POST returns `{ data, secret }` — secret shown once), `DELETE /api-keys/{uuid}`;
`GET|POST /webhooks` (`{ url, events: ["job.completed","job.failed","batch.completed","signature.completed"] }` → returns signing `secret` once), `DELETE /webhooks/{uuid}`, `POST /webhooks/{uuid}/test`.

### Billing
| Method | Path | Notes |
|---|---|---|
| GET | `/billing` | `{ plan, subscription, credits_balance, invoices: [...], payments: [...], gateways: ["paystack","stripe"] }` |
| GET | `/billing/quote` | `?plan&interval&currency` → `{ data: { type: new|upgrade|downgrade, price_minor, proration_credit_minor, tax_minor, tax_rate, total_minor, effective_at } }` |
| POST | `/billing/checkout` | `{ plan, interval: monthly|yearly, gateway?, currency }` → `{ redirect_url, quote }`, `{ activated: true }` (nothing due) or `{ scheduled: true, effective_at }` (downgrade at period end). `gateway` is required only when a payment is due. |
| POST | `/billing/credits` | `{ pack: "100|500|2000", gateway, currency }` → `{ redirect_url }` |
| POST | `/billing/cancel`, `/billing/resume` | cancel at period end / undo |
| GET | `/billing/invoices/{uuid}` | invoice PDF stream |
| POST | `/billing/webhooks/{gateway}` | gateway → platform (signature verified) |

### Signature workflows
| Method | Path | Notes |
|---|---|---|
| GET/POST | `/signature-requests` | create `{ file: uuid, title, message?, sequential, signers: [{name, email}] }` |
| GET | `/signature-requests/{uuid}` | with signers, status, audit trail, current document |
| POST | `/signature-requests/{uuid}/cancel` | |
| GET | `/sign/{token}` | public signer view `{ title, message, signer, document_url, status }` |
| GET | `/sign/{token}/document` | PDF stream for the signer |
| POST | `/sign/{token}` | `{ consent: true, typed_name?, signature_image?: dataURL png, page?, rect? }` |
| POST | `/sign/{token}/decline` | `{ reason }` |

### Support
`GET|POST /support-tickets` (`{ subject, category, body }`), `GET /support-tickets/{uuid}`, `POST /support-tickets/{uuid}/messages`.

### Administration (`/admin`, roles `admin|super_admin`; `support` may access tickets)
`GET /admin/stats?from=&to=` → `{ totals: {users, active_users_30d, jobs_today, jobs_month, storage_bytes, failed_jobs_7d, revenue_by_currency}, series: [{date, jobs, failed, signups}], top_tools, formats, plans: [{plan, count}], performance: {avg_duration_ms, p95_duration_ms}, api: {requests_7d} }`
`GET /admin/users?q=&role=&status=` · `PATCH /admin/users/{id}` (`role, status, plan, credits_adjustment, note`)
`GET /admin/organisations` · `GET /admin/jobs?status=&tool=` · `POST /admin/jobs/{uuid}/retry` · `GET /admin/queue`
`GET /admin/tools` · `PATCH /admin/tools/{slug}` (`enabled, min_plan, credit_cost`)
`GET /admin/plans` · `PATCH /admin/plans/{slug}`
`GET|PUT /admin/settings` · `GET|POST|PATCH|DELETE /admin/ai-providers` (API keys write-only)
`GET /admin/audit-logs?action=&user=` · `GET /admin/payments` · `GET|POST|PATCH|DELETE /admin/announcements`
`GET /admin/support-tickets` · `PATCH /admin/support-tickets/{uuid}` · `POST /admin/support-tickets/{uuid}/messages`

## Public Developer API (`/api/public/v1`)

Authenticate with `Authorization: Bearer <api key>`. Keys prefixed `tdms_test_` run in the **sandbox**: jobs are
processed normally but are not charged credits, outputs expire after 1 hour, and a 2 MB size limit applies.

| Method | Path | Description |
|---|---|---|
| GET | `/tools` | Tools available to the key's plan |
| POST | `/files` | Upload (`multipart/form-data`, field `file`) |
| GET | `/files/{uuid}` | File resource |
| DELETE | `/files/{uuid}` | Delete |
| POST | `/jobs` | `{ tool, files, params }` → `202` Job |
| GET | `/jobs/{uuid}` | Job status/result |
| GET | `/jobs/{uuid}/outputs/{fileUuid}` | Download an output (binary) |
| GET | `/usage` | Requests, credits and quota |

Rate limits (per key, per minute) by plan: Free 10, Starter 30, Professional 60, Business 240, Enterprise custom.
Responses include `X-RateLimit-Limit` / `X-RateLimit-Remaining`. Quotas → `429 quota_exceeded`.

### Webhooks
Each delivery is a `POST` with JSON `{ id, event, created_at, data }` and headers
`X-MetaStudio-Event`, `X-MetaStudio-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`.
Reject deliveries older than 5 minutes. Retries: 5 attempts with exponential backoff.

### Example
```bash
curl -H "Authorization: Bearer $TDMS_KEY" -F file=@report.pdf https://metastudio.example.com/api/public/v1/files
curl -H "Authorization: Bearer $TDMS_KEY" -H "Content-Type: application/json" \
     -d '{"tool":"compress-pdf","files":["<file-uuid>"],"params":{"level":"high"}}' \
     https://metastudio.example.com/api/public/v1/jobs
curl -H "Authorization: Bearer $TDMS_KEY" https://metastudio.example.com/api/public/v1/jobs/<job-uuid>
```

## Internal processing API (not public)
Laravel workers call the processing service: `POST {PROCESSING_URL}/v1/run` with
`Authorization: Bearer {PROCESSING_TOKEN}` and `{ operation, inputs: [{path, name}], params, output_dir }`
(paths relative to the shared storage volume). See `PROCESSING_ENGINE.md`.
