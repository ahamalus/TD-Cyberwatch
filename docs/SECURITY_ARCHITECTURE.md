# Security Architecture

Threat model: uploaded files are hostile; users may attempt cross-tenant access, quota abuse, SSRF, credential
stuffing, payment fraud and injection; the processing tier parses untrusted complex formats (PDF, Office, media).

## Controls matrix
| Requirement | Implementation | Verified by |
|---|---|---|
| HTTPS | TLS at Cloudflare/LB; `URL::forceScheme('https')` in production; HSTS when secure; secure session cookies | config |
| Authentication | Sanctum SPA session cookies (httpOnly, SameSite=Lax), session regeneration on login, `logoutOtherDevices` on password change | AuthTest |
| 2FA | RFC 6238 TOTP (verified against RFC vectors); secret encrypted at rest; 8 single-use SHA-256-hashed recovery codes | AuthTest |
| Brute force | 5 failed logins / 5 min per email+IP; `throttle:auth` 10/min per IP | AuthTest |
| Account enumeration | Forgot-password always 200 | AuthTest |
| RBAC | `role:` middleware (support/admin/super_admin); super-admin grants restricted; self-role change blocked; organisation roles owner/admin/member/viewer | PlatformTest |
| CSRF | Sanctum stateful CSRF (`XSRF-TOKEN`); exempt only signature-verified payment webhooks and the bearer-key public API | config |
| XSS | React escaping; strict CSP on the SPA; API responses `default-src 'none'`; previews `sandbox` CSP + `nosniff`; SVG/HTML never previewed as active content; `strip_tags` on stored free text | FileSecurityTest |
| SQL injection | Eloquent/query builder bindings only; LIKE wildcards escaped | review |
| Rate limiting | auth, uploads, jobs, webhooks test, billing, signer endpoints; public API per plan per key with headers | PlatformTest |
| Upload validation | Plan size limits; content signature detection (never trusts MIME/extension); executables & scripts rejected; extension-mismatch flagged | FileSecurityTest |
| Malware scanning | ClamAV clamd INSTREAM; infected → blocked + audit; `CLAMD_FAIL_CLOSED` for strict mode; `scan_status` shown to users | MalwareScanner |
| Filename sanitisation | `Filename::sanitize` / `safe_name` (basename, control chars, NFKC, allow-list); storage paths never contain user input | FileSecurityTest, test_security.py |
| Path traversal | Python `resolve_inside` (rejects absolute/backslash/NUL/escapes); Laravel `registerOutput` realpath confinement | test_security.py, JobTest |
| Archive / decompression bombs | Pillow `MAX_IMAGE_PIXELS` (100 MP); PDF page cap (3000); ZIP compression-ratio flag in forensics; LibreOffice/FFmpeg memory rlimits | test_security.py |
| Malicious PDFs | Engines run as an unprivileged user in a read-only, capability-less container; JavaScript/Launch/embedded files reported by Security Inspector; PDFs never rendered server-side with JS; flattening/redaction rewrite structures | test_pdf.py |
| SSRF | No server-side URL fetching for conversions (HTML→PDF accepts uploaded files only); webhooks must resolve to public HTTPS IPs (re-checked at delivery, no redirects); processing service on an internal network | PlatformTest |
| Process isolation | Subprocess argument lists (no shell), per-call timeouts, `RLIMIT_AS`, no core dumps, new session; LibreOffice in a throw-away profile with neutral input names; container `read_only`, `cap_drop: ALL`, `no-new-privileges`, `pids_limit`, CPU/memory limits | config |
| Secrets in params | `secret` params stripped before persistence; queued payload encrypted (`ShouldBeEncrypted`); AI/provider keys and webhook secrets encrypted columns; API keys stored as SHA-256 hashes, shown once | JobTest, PlatformTest |
| Internal API auth | Bearer token, constant-time compare (`hmac.compare_digest`) | test_security.py |
| Signed downloads | `temporarySignedRoute` (15 min default), tamper and expiry verified; `Cache-Control: no-store` | FileSecurityTest |
| Tenant isolation | Scoped queries; 404 on foreign resources | FileSecurityTest, PlatformTest |
| Payment integrity | Paystack HMAC-SHA512; Stripe `t`/`v1` HMAC-SHA256 with 5-min tolerance; idempotent handling; amount/currency mismatch rejected | PlatformTest |
| CSV/XLSX injection | Formula prefixes neutralised in metadata CSV, PDF→CSV/XLSX, worksheet export | test_metadata.py |
| Redaction | Text removed from content streams (not covered); images pixel-redacted; metadata and XMP scrubbed; output re-opened and searched — job fails if any string remains | test_pdf.py, Integration |
| Audit logging | `audit_logs` for auth, file, billing, admin, org, signature and API-key events with IP/UA | multiple |
| Security headers | X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy, COOP; CSP | FileSecurityTest |
| Secret management | Environment / secret manager only; `.env` git-ignored; admin seeded from env (no default password) | review |
| Retention & secure deletion | Plan-based expiry; overwrite-then-unlink for files ≤50 MB; encrypted volumes recommended (overwrite is not guaranteed on SSD/COW storage) | FileSecurityTest |

## Data-processing transparency (shown in the UI)
* **Local (browser)**: page thumbnails, PDF viewing and signature drawing happen in your browser.
* **MetaStudio servers**: every file operation runs on MetaStudio processing servers in the deployment's region.
* **External AI provider**: only AI Studio tools marked *AI* send extracted document text to the configured
  provider (default Anthropic). Deterministic tools (OCR, entities, sensitive-data scan) never leave the platform.
  Admins can flag providers with contractual zero-retention / no-training terms.

## Backups & disaster recovery
See DEPLOYMENT_GUIDE.md §Backups: nightly encrypted MySQL dumps + binlog PITR, Redis AOF, storage snapshots
(results are short-lived; uploads follow retention), restore drills quarterly.

## Residual risks / follow-ups
* Third-party parser vulnerabilities (MuPDF, LibreOffice, FFmpeg): mitigate by patch cadence and sandboxing;
  consider gVisor/Firecracker for the processing tier at scale.
* Overwrite-based deletion is best-effort on SSDs — use encrypted volumes / per-tenant keys for crypto-shredding.
* A penetration test and dependency audit (composer audit, pip-audit, npm audit) are required before launch.
