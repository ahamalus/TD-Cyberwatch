# Build status

Last updated: 2026-10-19 (session 1). Statuses: **Not Started · In Progress · Implemented · Tested · Blocked**.
"Tested" means automated tests were written **and executed** in this session with the results shown.

## Production deployment (Trust Data, 2026-11-21)

| Item | State |
|---|---|
| Public address | **https://cyberwatch.trustdata.ng** through a Cloudflare Tunnel (`cyberwatch-edge`) to the edge VM. No router port forwarding; the Jitsi and IIS routing is unchanged |
| Office address | https://192.168.1.241 (edge VM, Caddy internal CA, private networks only) |
| Hosting | Dell R630, Windows Server 2025 Hyper-V. VMs: `edge` 192.168.1.241, `cyberwatch` 192.168.1.242 (12 GB) |
| Health check | All PASS: containers, workers, scheduler, queue, audit chain, ClamAV 1.4.7 with official signatures, Zoho email, backup, edge-only rule, firewall |
| Backups | Nightly encrypted (age), copied daily to the Windows host. Restore drill PASSED 2026-11-21 |
| Email | Zoho (smtppro.zoho.com) as hello@trustdata.ng. SPF includes Zoho; Zoho DKIM verified; DMARC p=none (move to quarantine after review) |
| Phase 2 started | trustdata.ng connected via cPanel UAPI (wghp11.wghservers.com): connection test and capability discovery passed on the live server. The first full scan measured about 2.5 s per file (one HTTPS request per file over Starlink), so a two-WordPress site could not finish in 1 h. This led to parallel keep-alive reads, incremental scans and resumable full passes |

## Roadmap progress (2026-11-26)

| Phase | Status | Notes |
|---|---|---|
| 0. Dependable production | Done | Email (Zoho, SPF/DKIM), encrypted backups with restore drill, Cloudflare Tunnel |
| 1. Malware detection | Done | ClamAV + YARA; WordPress checksum verification; YARA self-test against official releases; learning from false-positive reviews |
| 2. Real hosting | Done, pilot continuing | cPanel verified on trustdata.ng; DNS TXT ownership verification added |
| 3. Quality and speed | Done | CI green (backend, frontend, browser tests incl. accessibility); code-split frontend; 200k-file scan in 45 s; per-server scan limit; RLS enforced via restricted DB login |
| 4. Payments and WhatsApp | Built; live test pending | Refunds, disputes, WhatsApp receipts/STOP/fallback. Needs Paystack test keys and a Meta WhatsApp account for the live test |
| 5. Hardening and compliance | Built; external items pending | Organisation MFA, single-use TOTP, off-server audit anchors, WCAG 2.2 AA automated checks, NDPA notice/export/erasure/retention. Pending: manual accessibility review (ACCESSIBILITY.md), NDPA management items (PRIVACY_NDPA.md), external pen test (PENTEST_SCOPE.md) |
| 6. Access-log analysis | Done | Live logs and ~/logs archives; brute force, flagged files used, uploads executed, sensitive files exposed |
| 7. Connectors | Built; live checks pending | SSH read-only (server-side fingerprints), WHM API (simulated server). Plesk, DirectAdmin, Imunify360, host agent, WordPress plugin still planned |
| 8. Operations | Done | NOC wall, NOC Monitor role, staff disable/re-invite, platform self-alerting (email), availability retry and firewall detection, power-cut catch-up, database growth fix |
| 9. Services and remediation | Built; first live use | Service desk with SLAs and allowances; customer authorisation and engineer grants; restore genuine WordPress files and quarantine with undo; entry-point investigation (logs, attacker IPs, outdated/vulnerable software); cPanel byte-exact reads |

## Security intelligence programme (2026-11-30)

| Phase | Status |
|---|---|
| 2-8. Vulnerability intelligence, code risk and persistence, explanations and score, remediation plans, Investigation Centre, dashboard and profile, explained alerts / Telegram / posture report | Done, deployed |
| 9. Hardening and regression | Done: 300 backend tests pass as the restricted runtime login; RLS guard; retention, health, rate limits |
| 10. Release tooling | Done: `deploy/scripts/update.sh`, release notes, release line in health output |

Details per phase: `docs/SECURITY_PLATFORM_PLAN.md`; deployable changes: `docs/RELEASE_NOTES.md`.

## Test runs executed (actual results)

| Suite | Command | Result |
|---|---|---|
| Backend (unit, integration, security) | `cd backend && pytest` | **104 passed**, 0 failed (PostgreSQL 16 + in-process SFTP server; FastAPI 0.149 / Starlette 1.9) |
| Backend lint | `ruff check app tests` | All checks passed |
| Backend dependencies | `pip-audit` (installed env) | No known vulnerabilities (after upgrading Starlette 0.46.2 → 1.9.0, which had 7 advisories) |
| Frontend unit/component | `cd frontend && npm test` | **12 passed** (Vitest 5 + Testing Library) |
| Frontend types | `npm run typecheck` | Clean |
| Frontend build | `npm run build` | Succeeds (single 1.2 MB JS bundle; code-splitting pending) |
| Frontend dependencies | `npm audit` | 0 vulnerabilities (after React Router 6.28 → 7.18.4 and Vitest/PostCSS upgrades; unused postcss-preset-mantine removed) |
| Live stack smoke test | API + Celery worker + beat + Redis + PostgreSQL + SFTP server | Connection test, capability discovery, baseline scan, detection of an injected `uploads/evil.php` (high-severity incident) all succeeded through the real queue |
| UI smoke (Chromium/Playwright) | 23 screens desktop + mobile, customer/admin/ops | All rendered against the real API with demo data; 0 console errors after fixes |
| Migrations | `alembic upgrade head` / `downgrade base` / `upgrade head` | Succeeded |
| Docker images | `docker build` backend + web; `docker compose up` (base + `docker-compose.local.yml`) | Both images build; full stack of 11 containers starts healthy |
| Local test kit | `start-local.sh` and `start-local.ps1` (PowerShell 7) on a clean volume set | `.env` generated, migrations + seed, admin created; through nginx: SFTP connection test, availability *up*, 6-file baseline, `simulate-attack` → 3 changes + High incident, alert email delivered to Mailpit; customer and admin browser sign-in with 0 console errors |
| Full system check (2026-11-08) | 106 backend tests; 15 frontend tests; browser walk-through of all 44 menu pages (admin, operations, customer) with staff MFA enrolment and MFA sign-in; SFTP scan → incident → email; `app.cli health` | All pass. Found and fixed: unpinned transitive dependency (kombu 5.7.0) broke Celery workers in fresh builds; queue outage returned HTTP 500 instead of leaving the job for recovery; admin menu links opened the operations portal; no way to activate invoice/bank-transfer plans after the trial |

## Feature status

### Phase 1 — Monitoring foundation
| Feature | Status | Files | Tests | Outstanding |
|---|---|---|---|---|
| Backend foundation, config, structured errors, security headers | Tested | `app/main.py`, `app/core/*` | security headers, no stack traces, unsafe production config refused | — |
| PostgreSQL schema + migrations + forced RLS + append-only triggers | Tested | `alembic/versions/0001_initial_schema.py`, `app/db/session.py` | RLS cross-tenant read/write tests | — |
| Authentication (Argon2id, sessions, CSRF, lockout, rate limits, MFA, recovery codes, reset, verification) | Tested | `services/auth.py`, `api/v1/auth.py`, `api/deps.py` | `test_auth.py` (11) | Enforce MFA per organisation (option) |
| Roles/permissions, tenant context, managed-service grants | Tested | `core/permissions.py`, `api/deps.py`, `api/v1/tenants.py` | escalation, support-agent, grant tests | — |
| Connector interface + registry + credential encryption | Tested | `connectors/base.py`, `connectors/registry.py`, `core/crypto.py` | ciphertext tenant binding, secret absence | KMS/Vault integration (optional) |
| SFTP connector (read-only, host-key pinning) | Tested | `connectors/sftp.py` | 13 end-to-end tests vs real SFTP server | Verify against the reseller's real hosts |
| cPanel UAPI connector | Tested, verified live | `connectors/cpanel.py` | mocked UAPI listing/hashing/binary/bad token; live CloudLinux/CageFS account (Nov 2026) | — |
| WHM API connector | Implemented (simulated WHM) | `connectors/whm.py` | 4 tests: files as chosen account, function allow-list, missing/foreign accounts, bad token, several accounts per login through the API | **Verify on a live WHM** (CONNECTORS.md checklist) |
| SSH read-only connector | Tested | `connectors/ssh_readonly.py` | 7 tests vs in-process SSH server: command allow-list and injection, path escape, lying server, SFTP fallback, forged mtime caught without re-downloads, home logs | Verify on a real shell account |
| Capability discovery + timestamped profiles | Tested | `monitoring/jobs.py` | capability assertions | — |
| Website & hosting registration, duplicate detection, verification (HTTP file) | Tested | `api/v1/websites.py`, `api/v1/hosting.py` | CRUD, duplicate, SSRF URL tests | DNS TXT verification |
| File inventory, streaming SHA-256, baseline, change detection, rename inference | Tested | `monitoring/inventory.py`, `monitoring/file_scan.py` | add/modify/delete/rename, limits, exclusions | — |
| Partial/failed scan handling (no false deletions) | Tested | same | permission-denied dir, failed root, emptied root, file-count limit | — |
| Scan history, snapshots, inventory, compare with baseline, CSV export | Tested | `api/v1/monitoring.py` | via flow tests | — |
| Job queue, scheduler, uniqueness, claim, retries/backoff, stale recovery, per-tenant concurrency, cancellation | Tested | `monitoring/jobs.py`, `workers/*` | overlap, double-claim, stale, concurrency, cancel, failure never succeeded | Dedicated per-host concurrency limit |
| Availability + TLS checks (SSRF-safe, pinned) | Tested | `monitoring/availability.py`, `core/http.py` | redirect, blocked redirect, real TLS handshake | — |
| Structured logging + redaction + audit chain | Tested | `core/logging.py`, `services/audit.py` | redaction, tamper detection | Off-box chain anchoring |
| Worker heartbeats + health | Implemented (live-verified) | `workers/tasks.py`, `services/health.py` | live smoke | CPU/memory per worker (only API host load shown) |

### Phase 2 — Security operations
| Feature | Status | Notes |
|---|---|---|
| Suspicious-file rules (documented, explainable) | Tested | `monitoring/rules.py` (7 rule tests) |
| Incidents: lifecycle, dedupe, assignment, notes, false positives, suppression rules | Tested | `services/incidents.py` |
| Evidence store (hashed JSON evidence, object storage for reports) | Tested | integrity verified on view |
| Risk scoring and correlation (explainable) | Implemented | Basic correlation (file changes + availability); tuning UI pending |
| Email notifications | Tested (mock SMTP) | Live SMTP not configured in session |
| WhatsApp Cloud API adapter | Implemented (mock-tested) | Needs Meta account, approved templates; delivery webhooks not processed |
| Role-based recipients, escalation, quiet hours, quotas, idempotency, retries, fallback | Tested | |
| ClamAV integration | Tested | `monitoring/malware.py`: clamd INSTREAM on the bytes already downloaded for hashing; signature hits are confirmed malware (Critical incident); verdict cache by SHA-256 with weekly rescan; files over 10 MB reported "too large to scan"; scanner outage reported "not scanned", never "clean". Verified against real ClamAV 1.4.7 (EICAR) and an in-process clamd for tests |
| YARA integration | Tested | `monitoring/yara_rules/webshells.yar` (6 PHP web-shell rules, heuristic → High incident needing review); 0 false positives on 40,079 real files (348 MB of npm and Python packages); rule changes need a regression test |
| Log analysis | **Not Started** | Shown as unavailable; never claimed |

### Phase 3 — Client portal
| Feature | Status | Notes |
|---|---|---|
| Design system, shell, responsive layouts, themes | Implemented | screenshots reviewed; WCAG audit pending |
| Dashboard (real data), websites + onboarding, hosting + discovery, monitoring config, file integrity, incidents, notifications, reports, billing, support, settings | Implemented | Component tests + browser smoke; full E2E journey tests pending |

### Phase 4 — Administration and operations portals
| Feature | Status | Notes |
|---|---|---|
| Platform overview, customers (suspend/reactivate), access control, connector registry, plans, payments, messaging, managed services, analytics, audit (+verify), configuration, health | Implemented | Backend permission tests cover access boundaries |
| Ops overview, scan queue (retry/cancel), diagnostics, global incidents (grant-gated detail), notification failures, worker health | Implemented | File/malware/log/evidence views explain grant/availability honestly |

### Phase 5 — Commercial
| Feature | Status | Notes |
|---|---|---|
| Configurable plans + backend-enforced entitlements, trials | Tested | |
| Paystack checkout, verification, idempotent webhooks, renewals, grace period, reminders, receipts | Tested (mocked Paystack) | **Needs sandbox keys** for live test; refund/dispute workflow not built |

### Phase 6 — Production readiness
| Item | Status |
|---|---|
| Dockerfiles, compose, edge proxy, backup/restore scripts | Implemented — **images not built in session** |
| Docs (deployment, security, connectors, integrations, operations) | Implemented |
| CI pipeline | Implemented (`.github/workflows/ci.yml`), not yet run on GitHub |
| Performance/resource tests at 50+ accounts | Not Started |
| Backup/restore drill | Not Started (scripts untested — need Docker host) |
| External penetration test / WCAG audit | Not Started |

## External credentials and infrastructure required
- Linux VPS or approved Hyper-V VM (DEPLOYMENT.md), domain + DNS, TLS certificate.
- SMTP account; Meta WhatsApp Business account with approved templates; Paystack test then live keys.
- At least one real SFTP account and one cPanel account (API token) for connector verification.
- `age` key pair for backups; off-site backup storage.

## Known limitations
- Polling-based detection only; no real-time file events. Malware scanning covers files up to 10 MB that CyberWatch can read; it cannot see what is never written to disk (e.g. injected database content).
- Risk scoring per incident is a documented heuristic. Code risk analysis (A, done 2026-11-29) covers PHP files only; JavaScript, database content and files skipped by SSH remote hashing are not analysed. AI review (B) is still planned.
- CyberWatch keeps fingerprints, not copies, of a site's own files: custom files cannot be diffed or restored (planned: E).
- Remediation covers files only (WordPress core/plugin restore, quarantine); database cleanup is manual (planned: F).
- WHM and SSH connectors are tested against simulated servers only; first live use should follow CONNECTORS.md checklists.
- Investigations can only explain what the host's access logs still contain.
- Report generation is synchronous (fine for pilot scale; move to worker for large estates).

## Planned upgrades (agreed 2026-11-26, in suggested order)

| # | Upgrade | What it adds | Needs |
|---|---|---|---|
| A | **Code risk analysis (built-in)** (done 2026-11-29, `app/analysis`) | Every changed PHP file analysed without sending code anywhere: exact injected lines for WordPress files (diff against the official copy), indicators (decode-and-execute, shell commands from request input, file writes from uploads, remote payload downloads, hidden administrator creation, changes inside login/authentication functions, heavy obfuscation), 0-100 score and Low/Medium/High/Critical, affected functions, impact, remediation, false-positive assessment | ~2-3 days |
| B | **AI code review (Claude, opt-in per organisation)** | Tailored explanation, impact, remediation and false-positive judgement for Medium+ findings, alongside (never replacing) A; structured output; secrets stripped before sending; falls back to A on refusal | Anthropic API key (server `.env`); privacy notice adds Anthropic as sub-processor; ~$0.02-0.05 per reviewed file |
| C | **Security assessment (automated, non-intrusive)** | On verified websites only, with the customer's authorisation per scan: TLS and security headers, exposed files (.env, .git, backups, wp-config copies), directory listing, WordPress user enumeration, XML-RPC, version disclosure, admin pages exposed, known-vulnerable software (reuses the investigation's version/vulnerability check), cookie flags; rate-limited, no exploitation, no password guessing, no load; findings as incidents plus a report | ~3-4 days |
| D | **Penetration testing as a managed service** | Service-desk request type "Penetration test" with a scope and rules-of-engagement form the customer signs, testing window, staff tooling, findings tracked to retest, and a report/attestation template | Qualified testers; contract template; insurance |
| E | **Known-good copies (remediation phase 3)** | Encrypted copies of a site's own files at the approved baseline: diffs for any file (feeds A), restore of custom theme files | Storage sizing |
| F | **WordPress plugin connector** | Real-time file events, database checks (injected posts/options, rogue admins), safe plugin updates with rollback, password/key resets, backups | Plugin build and wordpress.org listing |
| G | **Small usability items** | "Restore all official files" (core/plugin only); Remove in the website list menu | - |
| H | **Other connectors** | Imunify360 (via a host partner), host agent, Plesk/DirectAdmin when a customer needs them | Host cooperation / test accounts |
| I | **Release management** | Merge the feature branch to main, tagged releases, update/rollback procedure | - |
| J | **Live checks still owed** | WHM and SSH on real servers; Paystack test mode and WhatsApp; external pen test of CyberWatch itself (PENTEST_SCOPE.md) | Accounts and keys from Trust Data |
