# Deployment Guide

> Shared/cPanel hosting is **not** adequate: the processing tier needs native engines, long-running workers,
> sandboxing and multi-GB memory.

## 1. Reference topology
| Tier | Recommended | Notes |
|---|---|---|
| Edge | Cloudflare (TLS, WAF, CDN for `/assets/*`) or cloud LB | Forward `X-Forwarded-Proto`; set `TRUSTED_PROXIES` |
| Web/app hosts (Ubuntu 24.04 LTS) | Nginx + PHP-FPM 8.3 (`docker/app.Dockerfile`, `docker/web.Dockerfile`) | Stateless, ≥2 for HA |
| Worker hosts | `php artisan horizon` (same image) | Scale by queue depth |
| Processing hosts | `docker/processing.Dockerfile`, 4–8 vCPU / 8–16 GB each | Private subnet only; read-only, no capabilities |
| Database | Managed MySQL 8 (or self-hosted with replica) | utf8mb4, PITR enabled |
| Redis | Managed Redis 7 | sessions, cache, queues |
| Storage | Shared POSIX volume (EFS/NFS/Ceph) mounted at `/var/lib/metastudio/storage` on app, workers, processing | Encrypt at rest; S3 lifecycle via gateway is on the roadmap |
| Malware | ClamAV `clamd` (container) | needs egress for freshclam |
| Mail | SMTP/transactional provider | verification, resets, invites, signature requests |

## 2. Environment variables
* Laravel: see `backend/.env.example` (documented inline). Critical: `APP_KEY`, `DB_*`, `REDIS_*`,
  `PROCESSING_URL`, `PROCESSING_TOKEN`, `PROCESSING_STORAGE_ROOT`, `SESSION_SECURE_COOKIE=true`,
  `SESSION_DOMAIN`, `SANCTUM_STATEFUL_DOMAINS`, `FRONTEND_URL`, `CLAMD_SOCKET`, billing keys, `ADMIN_*` (seed only).
* Processing: see `processing/.env.example` (`MS_STORAGE_ROOT`, `MS_INTERNAL_TOKEN`, limits, AI defaults).
* Generate secrets with `openssl rand -hex 32`. Store them in a secret manager; never commit `.env`.

## 3. First deployment (Docker Compose, single host)
```bash
cp .env.docker.example .env && $EDITOR .env      # fill APP_KEY, DB passwords, PROCESSING_TOKEN
docker compose build
docker compose up -d mysql redis clamav processing
docker compose run --rm app php artisan migrate --force
docker compose run --rm -e ADMIN_EMAIL=you@example.com -e ADMIN_PASSWORD='…' app php artisan db:seed --force
docker compose up -d
curl -fsS http://localhost:8080/up && curl -fsS http://localhost:8080/api/v1/status
```
Then sign in as the admin → Admin → AI providers / Plans / Settings; configure Paystack/Stripe keys and webhook URLs
(`https://<host>/api/v1/billing/webhooks/paystack|stripe`).

## 4. Database migrations
`php artisan migrate --force` on every release **before** switching traffic (migrations are additive; never edit a
released migration). Take a snapshot before running destructive migrations.

## 5. Queue workers
Horizon supervisor `processing` consumes `high,default,low` (priority by plan), `timeout 960 s` (> `PROCESSING_TIMEOUT`),
3 tries with backoff. Dashboard: `/horizon` (admins only). Run `php artisan horizon:terminate` on deploy so workers
pick up new code. Scheduler: `php artisan schedule:work` (or cron `* * * * * php artisan schedule:run`).

## 6. Health checks & monitoring
* `GET /up` (Laravel), `GET /api/v1/status` (processing + engines), processing `GET /health`.
* Horizon metrics (throughput, wait time, failed jobs); Admin → Queue & Analytics (p95 duration, success rate).
* Logs: Laravel daily logs (ship to ELK/Loki), processing service stdout (JSON-ready), Nginx access/error.
* Alerts: queue wait > 60 s, failed jobs > 1 %, processing health down, disk > 80 %, ClamAV signature age > 24 h.

## 7. Backups
* MySQL: nightly encrypted logical dump + binlog/PITR (managed service snapshots acceptable); retain 30 days.
* Redis: AOF enabled (sessions/queues are reconstructible; losing them logs users out and drops queued jobs).
* Storage: daily snapshots of the shared volume (most files expire within 24–168 h by design).
* Secrets: escrow `APP_KEY` — **losing it makes encrypted columns (2FA secrets, AI keys, webhook secrets) unreadable.**

## 8. Restore procedure (tested quarterly)
1. Provision DB from snapshot/PITR to the target time; 2. restore storage snapshot; 3. deploy the matching release
tag; 4. `php artisan migrate --force`; 5. `php artisan horizon:terminate`; 6. verify `/up`, `/api/v1/status`, sign in,
run a test job (Compress PDF) end-to-end, download result.

## 9. Deployment & rollback
* Build immutable images tagged by git SHA; deploy app/workers/processing together.
* Rolling deploy: migrate → update processing (backward-compatible operations) → update app/workers → web.
* Rollback: redeploy previous tag; migrations are additive so the previous code runs against the newer schema;
  if a migration must be reverted, restore from the pre-deploy snapshot.

## 10. Hardening checklist
- [ ] `APP_DEBUG=false`, `APP_ENV=production`, HTTPS only, `SESSION_SECURE_COOKIE=true`
- [ ] Processing hosts unreachable from the internet; egress only if an external AI provider is enabled
- [ ] ClamAV running with `CLAMD_FAIL_CLOSED=true`
- [ ] Encrypted storage volume and DB; least-privilege DB user
- [ ] Cloudflare WAF + rate rules on `/api/v1/auth/*`
- [ ] Dependency audits (`composer audit`, `pip-audit`, `npm audit`) clean; penetration test completed
- [ ] Licensing obligations reviewed (KNOWN_LIMITATIONS.md §Licensing)
