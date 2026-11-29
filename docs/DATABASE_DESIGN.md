# Database Design

MySQL 8 (verified on MariaDB 10.11 — 53 tables; SQLite used for fast tests). All migrations live in
`backend/database/migrations`. Conventions: `id` bigint PKs internally, `uuid` columns for anything exposed,
`*_at` timestamps, money in minor units (`*_minor`), JSON for extensible structures, soft deletes on
users/organisations/workspaces/files.

## Entity overview
```
users ─┬─< organisation_members >─ organisations ─< organisation_invitations
       │                              └─< workspaces ─< workspace_members
       ├─< files ─┬─ file_metadata ─< metadata_fields
       │          ├─< file_hashes
       │          ├─< file_versions (file_id = root upload, version_file_id = derived file)
       │          └── parent_file_id (self) / processing_job_id (producer)
       ├─< processing_batches ─< processing_jobs ─┬─< processing_job_steps
       │                                         ├─< processing_job_inputs >─ files (ordered)
       │                                         └─< processing_results >─ files
       ├─< metadata_profiles, file_comparisons, reports
       ├─< signature_requests ─< signature_request_signers ─< signatures
       ├─< subscriptions >─ plans ; payments ; invoices ; processing_credits (ledger) ; usage_records
       ├─< api_keys ─< api_requests ; webhooks ─< webhook_deliveries
       ├─< ai_usage >─ ai_providers ; support_tickets ─< support_ticket_messages ; notifications
       └─< audit_logs
roles ─< permission_role >─ permissions ; processing_tools (admin overrides) ; system_settings ; announcements
Laravel infrastructure: sessions, cache, jobs, job_batches, failed_jobs, password_reset_tokens, personal_access_tokens
```

## Tables (key columns, constraints, indexes)
| Table | Purpose | Notes |
|---|---|---|
| users | Accounts | `role` (user/support/admin/super_admin) idx, `status` idx, encrypted `two_factor_secret`, encrypted hashed recovery codes, `current_organisation_id`, soft deletes |
| roles / permissions / permission_role | RBAC catalogue | system + organisation scoped roles; seeded |
| organisations / organisation_members | Tenancy | unique (organisation_id, user_id); member role owner/admin/member/viewer |
| organisation_invitations | Invites | `token_hash` unique (SHA-256; plain token only emailed), `expires_at` |
| workspaces / workspace_members | Workspace grouping | personal/team |
| files | Every stored file | `uuid` unique, `kind` upload/result/thumbnail/preview, `storage_path` (relative, never user-derived), `detected_format` idx, `family` idx, `sha256` idx, `scan_status`, `expires_at` idx (retention), soft deletes; idx (user_id, kind, created_at) |
| file_versions | Version chain of a root upload | unique (file_id, version) |
| file_hashes | Additional digests | unique (file_id, algorithm); `value` idx |
| file_metadata | **Extensible metadata model**: searchable core columns (title, author idx, software, camera, gps lat/lon, field_count) + JSON `summary`, `groups`, `editable` | 1:1 with files |
| metadata_fields | One row per extracted tag (group, name, value) | idx (group, name) — enables "find all files where XMP-dc:Creator = …" |
| metadata_profiles | Reusable edit/sanitise templates | JSON set/remove/keep |
| processing_tools | Admin overrides of the registry | `slug` unique |
| processing_batches | Batch header + counters | status idx |
| processing_jobs | One processing operation | `uuid` unique, status idx, (user_id, created_at), (organisation_id, created_at), (status, created_at), `params` (secrets stripped), `result_data`, `warnings`, error code/message, attempts, queue/priority, credits_charged, timestamps per state, `expires_at` |
| processing_job_steps | Step timeline (validating/queued/processing/verifying) | |
| processing_job_inputs | Ordered inputs | PK (job, file), `position` |
| processing_results | Outputs + role | |
| file_comparisons / reports | Comparison summaries; generated reports | |
| signature_requests / signature_request_signers / signatures | Signing workflow | signer `token_hash` unique; signatures store document hash before/after, IP, method |
| plans | Plans with JSON `limits` and `features`, multi-currency `prices`, `gateway_plan_codes` | `slug` unique |
| subscriptions | Per user/org | status idx, gateway ids, period, cancel flags, failed_payment_count |
| payments | Gateway charges | `reference` unique, status idx, purpose subscription/credits |
| invoices | Paid invoices/receipts | `number` unique, JSON lines |
| processing_credits | **Immutable credit ledger** | `delta`, `balance_after`; balance = latest row; writes serialised with row lock |
| usage_records | Per-job usage for analytics/quotas | (user_id, usage_date), tool idx, format idx |
| api_keys | Hashed API keys | `key_hash` unique (SHA-256), prefix idx, sandbox flag, expiry, revocation |
| api_requests | API access log | created_at idx |
| webhooks / webhook_deliveries | Outbound events | encrypted secret; delivery attempts |
| ai_providers / ai_usage | AI configuration (encrypted key) and token accounting | |
| audit_logs | Security/audit trail | action idx, (subject_type, subject_id), created_at idx; append-only |
| support_tickets / support_ticket_messages | Support desk | |
| system_settings / announcements | Platform configuration | |

## Integrity and transactions
* Foreign keys everywhere with explicit `cascade` / `nullOnDelete` semantics (history survives user deletion via
  `nullOnDelete` on jobs, usage and audit).
* Job finalisation (outputs, results, versions, metadata, credits, usage) runs in one transaction.
* Credit ledger writes lock the user row (`lockForUpdate`) to serialise balance computation.
* Billing webhook handling locks the payment row; handlers are idempotent (status checks).

## Retention & deletion
* `files.expires_at` = upload time + plan `retention_hours` (Free 2 h … Enterprise 30 days); the
  `metastudio:purge-expired` command (every 15 min) overwrites (≤50 MB) and unlinks files, then soft-deletes rows.
* Account deletion: `pending_deletion` → after 14-day grace, files purged, keys revoked, PII anonymised, user
  soft-deleted (`metastudio:process-account-deletions`).
* Failed queue jobs pruned after 30 days; audit logs retained (configure archival per compliance needs).

## Tenant isolation
Every file/job query is scoped: `StoredFile::visibleTo($user)` (own files + organisations the user belongs to),
jobs/batches/profiles/keys/webhooks by `user_id`, organisations by membership. Cross-tenant access returns 404 (no
existence oracle). Covered by `FileSecurityTest::test_tenant_isolation_between_users` and the public-API test.
