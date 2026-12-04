# Security intelligence and remediation platform: gap report and plan

Assessment of the CyberWatch codebase (2026-11-29) against the "Security Intelligence, Threat Analysis,
Automated Remediation and Website Cleanup Engine" brief, and the order in which the gaps are being closed.
Status: **Exists** (working, tested), **Partial** (works but incomplete), **Missing**, **Blocked** (needs an
access path CyberWatch does not have yet; see "Dependencies").

## 1. What exists, what is partial, what is missing

| # | Area | Status | What is there today | Gap |
|---|---|---|---|---|
| 1 | Monitoring architecture | Exists | FastAPI + PostgreSQL (row-level security per tenant) + Celery workers/queues, scheduler, per-host concurrency limits, incremental scans, NOC wall, self-alerting | - |
| 2 | Websites, multi-tenant | Exists | Organisations, roles, RLS, DNS/file ownership verification, managed-service grants | Roles differ in name from the brief (see 14) |
| 3 | cPanel / SFTP / SSH / WHM | Exists (WHM, SSH simulated only) | Read-only connectors; byte-exact cPanel reads; host-key pinning; separate write login for remediation (SFTP) | Live checks for WHM/SSH |
| 4 | WordPress detection | Exists (Phase 2) | Core, plugin and theme versions from files; checksums from wordpress.org (core, plugins); closed plugins reported as unsupported | - |
| 5 | Version checks | Exists (Phase 2) | Latest releases from wordpress.org, persisted per component, refreshed daily and after scans | - |
| 6 | Vulnerability scanning | Exists (Phase 2) | Wordfence feed cached daily; persisted findings with open/remediated history; six classifications; NVD/CISA KEV enrichment; provider status | Live check of the Wordfence feed on the server (`app.cli wordfence-check`) |
| 7 | File integrity monitoring | Exists | Full/incremental scans, change types, permissions, baseline approval, content approval, guarded data files | Diff view for changed files (needs stored content: plan E) |
| 8 | Malware detection | Exists (Phase 3) | ClamAV + YARA (self-tested against official WordPress), vendor checksum verification, heuristics, cached verdicts; built-in code risk analysis with per-finding explanation, obfuscation/entropy scoring, injected-line analysis against the official copy; confidence tiers (confirmed / likely / suspicious / low) | JavaScript and database content are not analysed |
| 9 | Suspicious files | Exists | Scripts in uploads, disguised names, double extensions, hidden scripts | - |
| 10 | SSL monitoring | Exists | Expiry/invalid/chain checks with incidents | - |
| 11 | Security configuration checks | Missing | - | Headers, exposed files (.env/.git/backups), directory listing, XML-RPC, user enumeration, PHP version (plan C) |
| 12 | Scheduling / background jobs | Exists | Per-website schedules, retries, catch-up after outages | Intel refresh and post-remediation verification schedules |
| 13 | Alerting | Exists (Phase 8) | Email (redesigned), WhatsApp, Telegram, policies, quiet hours, escalation, dedupe; explanation and "can CyberWatch fix it" in alerts; score-drop and clean-up-result alerts | WhatsApp carries only the approved incident template (no explanation, no event alerts) |
| 14 | Backuply / backups | Missing (site backups) | Platform's own encrypted backups; per-change encrypted copies for undo | No site backup integration; no "recent recoverable backup" check before destructive actions |
| 15 | Remediation | Exists (Phase 5), partly blocked | Service desk with authorisation and grants; remediation plans (investigate, quarantine, restore official, permission fixes, manual config/password steps) with verification outcomes per step; quarantine outside the web root where the login allows (else removal) with undo; Remediation Centre | Component updates and DB/account cleanup need the WordPress plugin connector (F) |
| 16 | Audit trail | Exists | Hash-chained, anchored off-server, every action recorded | - |
| 17 | Threat explanation / AI | Exists (Phase 4), AI pending | Structured explanation per incident (what/where/why/fix/can-we-fix/verify) in technical and executive views; investigation hypotheses | Optional AI layer (roadmap B) |
| 18 | Configuration / integrations | Exists | Pydantic settings, health checks | Provider status page for intel sources |

Other brief items: **risk scoring**: per incident, plus (Phase 4) a website security score with daily history and
separate cleaned/secured statuses; **investigations**: per service request,
plus (Phase 6) a cross-finding Investigation Centre with cases; **reports** (PDF/CSV) include (Phase 8) a security posture report with score, trend over the period and remediation.

## 2. Bugs and weaknesses found during the audit (all fixed)

cPanel API rewrote HTML content (wrong fingerprints, false "modified" warnings); live logs rejected by the new
byte-exact check; failed remediation errors hidden as "unexpected error"; nested WordPress installs resolved to
the wrong release; duplicate requests per incident; database growth from per-scan file lists; missed nightly jobs
after power cuts. See the git history for each fix and its regression test.

## 3. Cleaned is not secured

A website is **Cleaned** when no active malware or unauthorised files remain, confirmed by a fresh scan. It is
**Secured** only when the likely ways back in are also closed. CyberWatch will keep two separate statuses per
website and never show "Clean and secured" until every reinfection check passes:

| Reinfection path | How CyberWatch checks | Access needed |
|---|---|---|
| Vulnerable or outdated core/plugins/themes | Vulnerability intelligence (Phase 2) | Files (have) |
| Persistence in files | mu-plugins, `.user.ini`/`php.ini` `auto_prepend_file`, `.htaccess` handlers/redirects, includes in `wp-config.php`, PHP in uploads, files reappearing after quarantine | Files (have) |
| Malicious cron jobs | WordPress cron (`cron` option) and system crontab | **Blocked**: database or WordPress plugin; `crontab -l` via SSH allow-list |
| Unknown administrator accounts | WordPress users with administrator role created recently | **Blocked**: database or WordPress plugin |
| Compromised credentials | Cannot be measured; recorded as an engineer/customer attestation with dates (WordPress admins, hosting/cPanel, FTP/SFTP, database, salts rotated) | Attestation |
| Database injections | Scripts/iframes/redirects in posts and options | **Blocked**: database or WordPress plugin |
| Entry point identified | Investigation (logs) | Logs (have) |

Where a check is blocked, the status says so ("Secured: not verified - cron jobs and accounts not checked")
rather than passing it silently.

## 4. Dependencies and decisions

1. **Database / WordPress-level access** (admin accounts, cron, DB injections, safe updates): the WordPress
   plugin connector (roadmap F) is the safest route; read-only database credentials are an alternative.
2. **Wordfence Intelligence API key** (free) for confirmed vulnerabilities; without it CyberWatch reports
   "vulnerability information unavailable", never "not vulnerable".
3. **NVD API key** (free, higher rate limit) for CVE enrichment; optional.
4. **Anthropic API key** for the optional AI layer (opt-in per organisation).
5. **Telegram**: built (Phase 8); needs a bot token from @BotFather in the server .env, then `app.cli telegram-setup`.
6. **Backuply**: integration requires its API and the site's plugin; until then "backup before destructive
   action" uses CyberWatch's own encrypted copies of the files being changed (already in place) and is blocked for
   database actions.

## 5. Implementation sequence

| Phase | Scope | Status |
|---|---|---|
| 1 | Audit and plan (this document) | Done |
| 2 | Vulnerability intelligence: provider adapters (wordpress.org versions, Wordfence, NVD enrichment) with independent failure, persisted per-site software and vulnerability findings, classification (outdated / confirmed vulnerable / unsupported / potentially vulnerable / unavailable / remediated), theme detection, scheduled refresh, provider status | Done (2026-11-29): `app/vulnintel`, Software & vulnerabilities tab, `app.cli wordfence-check`; tests in `test_vulnintel.py`. Live Wordfence validation pending the key on the server |
| 3 | Malware detection: confidence tiers, obfuscation/entropy scoring, persistence checks (section 3), built-in code risk analysis (roadmap A) | Done (2026-11-29): `app/analysis` (code_risk, persistence, service), Threats & persistence tab; tests in `test_threats.py`. False-positive review against WordPress 6.7.1 core, Elementor, Query Monitor, WP-CLI, Action Scheduler, WordPress Importer and WP Super Cache (5,000+ PHP files): no genuine file above Medium except one core installer file (excluded once checksums verify it) |
| 4 | Threat explanations (what/where/why/consequences/fix/can-we-fix/verify; admin and executive views) and website security score with history; cleaned vs secured statuses | Done (2026-11-29): `app/security` (explain, posture), incident Explanation (technical/executive), Security card on the website overview with score history, cleaned/secured checks and clean-up attestations; tests in `test_security_posture.py` |
| 5 | Remediation engine: plans, Remediation Centre, verification outcomes, permission fixes, quarantine outside web root where possible, component updates (needs F) | Done (2026-11-30): `services/remediation_plans.py`, permission fixes and quarantine outside the web root in `services/remediation.py`, plan panel on service requests, Remediation Centre (ops), customer read-only plan; tests in `test_remediation_plans.py`. Component updates are plan steps marked blocked until the WordPress plugin connector (F) exists |
| 6 | Investigation Centre across findings | Done (2026-11-30): `services/investigation_centre.py` (timeline, correlated leads with explained links and hypotheses, shared indicators, cases with notes/conclusion/log investigation), customer Investigations page, staff Investigation Centre (cross-organisation indicators as counts); tests in `test_investigation_centre.py` |
| 7 | Dashboard and website security profile | Done (2026-11-30): `app/security/profile.py` (fleet posture, website profile, prioritised recommendations), Security posture section on the customer dashboard, printable website security profile page, score column on the websites list, posture counts on the ops overview; tests in `test_security_profile.py` |
| 8 | Alerts with explanations, Telegram, reports with score and trends | Done (2026-11-30): explanation in every incident alert (email, Telegram), Telegram channel (`services/telegram.py`: per-person linking, verified webhook, delivery with email fallback, `app.cli telegram-setup`), score-drop and clean-up-result alerts per alert policy, Security posture report (score and change over the period, malware/secured, software, remediation); tests in `test_alerts_reports.py`. Telegram goes live once the bot token is in the server .env |
| 9 | Hardening and regression | Done (2026-11-30): full suite run as the restricted runtime login (300 passed); RLS guard test for every tenant table; retention for score history, closed findings, replaced plans and unused intelligence caches; health alerts for late daily jobs, unusable vulnerability data and half-configured Telegram; rate limits on costly actions; quarantine refuses a symlinked folder; dashboard reuses yesterday's scores (60 sites: 0.13 s); website removal with all new data; migrations 0012 -> 0018 and back on a populated database; pip-audit and npm audit clean; tests in `test_hardening.py` |
| 10 | Deployment notes and release | Done (2026-11-30): `deploy/scripts/update.sh` (backup, fast-forward, rebuild, health check, recorded history, `--rollback` refused across migrations; tested end to end), deployed commit and schema in `app.cli health` and System Health, PASS/WARN/FAIL health output, `docs/RELEASE_NOTES.md`, runbooks updated; tests in `test_deploy_scripts.py` |

**Programme status (2026-11-30):** Phases 1-10 are complete; Phases 2-8 are deployed. What remains needs access
CyberWatch does not have yet: WordPress-level checks (cron jobs, administrator accounts, database injections) and
safe component updates need the WordPress plugin connector (roadmap F) or read-only database credentials; the AI
review layer (roadmap B) needs an Anthropic API key and a privacy-notice update; Backuply integration needs its API;
live verification of the Wordfence feed and Telegram needs their keys on the server.
