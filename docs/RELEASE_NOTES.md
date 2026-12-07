# Release notes

How to update: `sudo bash /opt/cyberwatch/deploy/scripts/update.sh` (backup, pull, rebuild, migrate, health check;
see DEPLOYMENT.md section 6). Roll back with `--rollback` (refused across database migrations: restore the backup
taken by the update instead).

## Controlled remediation: completion pass - 2026-12-07

**No database migration, no new settings.** Nothing is changed on any website by this update; every change still
needs the customer's approval of that exact operation.

- **Notifications:** approvers (owner, admin, security lead) are emailed when a change needs approval, when files
  are installed but the WordPress database upgrade is pending, when a change fails or a rollback fails, after every
  verification outcome and when a change is found interrupted (one email per event; idempotent).
- **Verification:** removed and quarantined files are probed over HTTPS (pinned, no redirects) and must not be
  reachable; an exposed file turns "Resolved" into "Verification failed". Rollbacks are re-verified after the next
  scan (version back to the previous one, website responding); a partial rollback lists what was restored.
- **Interrupted changes:** a change still "executing" or "rolling back" after 30 minutes (worker restart) is marked
  "Interrupted" with recovery steps by the stale-job sweep; it can be rolled back from its archive.
- **Archive retention:** encrypted pre-change archives are deleted 90 days after the change completed (nightly
  retention job); rollback then explains that the archive has expired.
- **History and audit:** filters by component, severity, administrator, date range and "needs attention" (plus the
  existing status, website, operation type and risk), applied to the list and the CSV export. Admin portal >
  **Remediation history**: read-only cross-organisation history for auditors (`platform:audit:read`).
- **Approval Centre tiles:** pending approvals, approved, in progress, successful, failed, database upgrades
  pending, rollbacks, websites needing attention. The change page follows the ten review sections (security
  finding, threat explanation, proposed remediation, compatibility, backup verification, approval history,
  execution progress, affected files/components, verification results, rollback information).
- **Rate limits:** approve/reject (30 per 5 minutes per user), propose (30), execute, rollback and backup checks
  (10 per 5 minutes per user).

Checks after updating: open Respond > Remediation approvals (tiles load); as an auditor, Admin > Remediation history.

## Controlled Remediation Engine (Phase B) - 2026-12-06

**Database migration 0021** (two new tenant tables with forced row-level security: `backup_verifications`,
`remediation_operations`; run automatically). **New settings** (optional, defaults shown):
`CW_REMEDIATION_BACKUP_MAX_AGE_HOURS=48`, `CW_REMEDIATION_APPROVAL_TTL_HOURS=168`, package/archive limits
(`CW_REMEDIATION_MAX_PACKAGE_BYTES`, `..._MAX_UNPACKED_BYTES`, `..._MAX_FILES`, `..._MAX_ARCHIVE_BYTES`). **New
permissions** `remediation:read` (every tenant role that reads) and `remediation:approve` (owner, admin, security
lead; never grantable to staff), seeded at start-up. Nothing is changed on any website by this update.

- **Remediation Approval Centre** (customer menu: Respond > Remediation approvals): every change Trust Data proposes,
  with organisation, website, finding, severity and confidence, component, files, target version, expected outcome,
  risks, pre-checks/compatibility, backup evidence, rollback plan, requester and status. Approve (both
  acknowledgements; the website name typed for high-risk changes; "PERMANENTLY DELETE" for purges), reject or ask
  for information (reason required), cancel, roll back, confirm a database upgrade, export the history (CSV).
- **Approval binding:** an approval covers one exact change (SHA-256 fingerprint of what it depends on: installed
  version, file fingerprints, target, package source). If the website changes before execution, the approval is
  withdrawn and the updated proposal needs approving again. Approvals expire after 7 days. The proposer can never
  approve; the approver can never execute; staff can never approve.
- **Backup evidence (Option C):** cPanel `Backup::list_backups` (levels: exists, metadata verified; CyberWatch never
  claims integrity or restore tests it cannot perform) and owner confirmation (recorded as self-attested). A change
  that needs a backup cannot be approved without recent sufficient evidence; there is no override.
- **Plugin and theme updates from wordpress.org only:** URL built from the validated slug and version; the zip is
  checked in memory (single top folder, no traversal/absolute paths/links, size, file-count and compression-ratio
  limits); every plugin file must match wordpress.org's published checksums and the file set must be exact; the
  header must state the target version and its "Requires at least" is checked against the site. The current folder
  is archived (AES-GCM, in CyberWatch storage), the new one is staged outside the web root when the login reaches one
  (else in `wp-content/upgrade`, as WordPress does), read back, then swapped by rename; site-specific non-PHP files
  are kept, extra PHP files are reported and not carried over. Database upgrades are detected (schema-version
  markers): the status becomes "FILES INSTALLED – AWAITING WORDPRESS DATABASE UPGRADE" until the customer confirms.
  Premium plugins (e.g. Elementor Pro) stay guided manual updates.
- **Disable / remove / quarantine / purge:** disabling or removing moves the folder outside the web root (or, where
  impossible, renames it to a hidden folder WordPress ignores / removes it with the encrypted archive kept); the
  plugin's database tables are never touched. Multiple-file and folder quarantine (folders that are WordPress
  itself are refused). Permanent deletion is its own critical operation.
- **Rollback:** automatic when a step fails after files changed, and on request; the restored state is checked file
  by file against the archived fingerprints. A failed rollback is flagged with recovery steps.
- **Verification after the next scan:** Successfully Resolved, Partially Resolved, Files Installed – Awaiting
  Database Upgrade, Still Vulnerable, Threat Reappeared (also detected for 30 days after removal), Verification
  Failed (including a website that stops responding), Rollback Completed, Rollback Failed.
- **Audit:** every transition is in the hash-chained audit trail with the change fingerprint; no credentials.
- Staff: request page > **Controlled changes** (propose updates from the vulnerable-component list, other changes,
  execute approved changes, roll back, check cPanel backups); Remediation Centre lists every operation.
- WordPress core with database upgrades, administrator accounts, cron jobs and database injections remain guided
  manual work.

## Vulnerability accuracy, explanations, remediation plans (Phase A) - 2026-12-04

**Database migration 0020** (adds columns only; run automatically). No change is made to any website.

- **Accuracy:** a match is no longer "confirmed" when the intelligence is ambiguous. It becomes *potential* with the
  reason to verify when: the advisory names a different edition (e.g. the free Elementor plugin listed against
  Elementor Pro); a published fix lies inside the advisory's own affected range (editions or branches mixed, e.g.
  WP File Manager free <= 7.2.1 and Pro <= 8.3.4); or NVD's affected versions exclude the installed version.
  Disagreements on severity (Kirki: Wordfence 9.8, NVD 6.5) or on authentication are shown as notes. Advisories that
  describe the same weakness with the same fix are flagged as possible duplicates and counted once.
- **Fix versions follow the installed branch** everywhere (WordPress 6.8.2 -> 6.8.13, not 4.7.40).
- **Explanations:** every finding has a 10-point technical explanation (what, how, who, login needed, consequences,
  known exploitation, affected component, fixed version, safest remediation, verification) and an executive summary,
  built only from Wordfence, NVD and CISA data; anything a source does not state says so.
- **Remediation plans per component:** recommended and required version, wordpress.org compatibility (WordPress and
  PHP), maintained / closed / possibly abandoned / vendor, method (wordpress.org, vendor manual, WordPress core
  manual), backup, steps and rollback. Nothing is changed automatically.
- **Exposed versus compromised:** per component, whether signs of compromise exist in its files, persistence checks
  or incidents, separately from the vulnerability itself, with what is not checked yet.
- **Organisation-wide view** (Overview): unique vulnerabilities, affected installations and websites, severity and
  confidence apart, known exploited.
- **Investigation report fix:** the "WordPress and plugins" section counted at most 10 vulnerabilities per component
  ("10 known vulnerabilities") and listed every branch's fix; it now shows the true count, "the 3 most serious of N"
  and the fix for the installed version.
- NVD lookups now also store the CVSS vector, CWE and affected ranges; the daily refresh re-evaluates websites after
  them. wordpress.org lookups store the required WordPress/PHP and tested-up-to versions.

## update.sh: works when run as root on the app account's checkout - 2026-12-03

- `update.sh` stopped with "/opt/cyberwatch is not a git checkout" on production: its first check ran git as root,
  and git refuses a repository owned by another account ("dubious ownership"). All git calls now run as the
  `cyberwatch` account; a real failure now shows git's own message. Covered by a test that runs the script as root
  on a checkout owned by another account.
- The fixed script reaches the server with this update, so update once the manual way (below), then use update.sh.

## Wordfence: per-key request budget (after Wordfence's rate-limit warning) - 2026-12-03

**Database migrations: none.** Rollback with `update.sh --rollback` is safe.

- Wordfence warned that the API key exceeded its rate limit (continued excess can suspend the key). CyberWatch now
  sends at most one Wordfence request per key every 35 minutes (`CW_WORDFENCE_MIN_INTERVAL_MINUTES`), from all
  processes together, and nothing for an hour after any HTTP 429. Requests over the budget are held back without
  sending, with the time the next one is allowed.
- Automatic retries after a rate limit now start at 40 minutes (were 10) and never run before the allowance returns.
- Investigations that need fresh data no longer trigger a download while the key is held back.
- Integrations card: shows until when no request will be sent.

After the update: do not press Save and test, Retest or Sync now until an hour after the last warning. Then press
**Save and test once**; the import follows from that single download.

## Wordfence Intelligence API v3 (fixes "Wordfence answered HTTP 410") - 2026-11-30

**Database migration 0019** (adds columns only; run automatically). Rollback needs the backup taken by the update.
**New Docker volume `intel`** (created automatically by `docker compose up`; mounted on api and worker-monitoring).

- Cause: CyberWatch called `https://www.wordfence.com/api/intelligence/v2/vulnerabilities/scanner`. Wordfence removed
  API v1/v2; they answer HTTP 410 ("The requested version of this API has now been removed"). The key was never the
  problem, and the daily vulnerability refresh was failing for the same reason.
- Wordfence allows about one feed download per key every 30 minutes (measured): Save and test downloads the feed
  once and the worker imports that same download; a rate-limited sync retries itself (10 min ... 4 h).
- Now: API v3, production feed (descriptions, CVSS, CWE, remediation) with automatic fallback to the scanner feed if
  the production feed is too large; key sent only as `Authorization: Bearer`. Save and test accepts a key only when
  Wordfence returns real vulnerability data; a failed test keeps the key in use. Clear messages for HTTP 400, 401,
  403, 404, 410, 429 and 5xx; retries with backoff for 429/5xx.
- Integrations card: connection status, API version, key status, last test, last sync, records imported, last error;
  buttons Retest connection, Sync now, Update API configuration.
- Software & vulnerabilities tab: Wordfence remediation advice, weakness (CWE) and description per finding.
- Settings: `CW_WORDFENCE_FEED_URL` is no longer read (delete it from `.env` if present). New optional
  `CW_WORDFENCE_API_BASE` (default v3), `CW_WORDFENCE_FEED` (production|scanner), `CW_WORDFENCE_CACHE_HOURS` (20),
  `CW_WORDFENCE_RETRIES` (3).

After the update: Admin > Configuration > Wordfence Intelligence > enter the key > **Save and test** (once). Expect
"Connected: Wordfence Intelligence API v3 accepted the key..." and, within a few minutes, about 48,000 records under
*Vulnerability records* (45,265 vulnerabilities on 2026-11-29). The server check also downloads the feed, so run it
only 30 minutes or more after the last Save and test or sync:
```bash
sudo -u cyberwatch docker compose exec api python -m app.cli wordfence-check
```
Expect `RESULT PASS`.

## Integration keys in Admin > Configuration - 2026-11-30

**Database migrations: none** (uses the existing platform settings table). Rollback with `update.sh --rollback` is
safe; keys saved in the admin page are then ignored and the `.env` values apply again.

- Platform admins can enter the SMTP, WhatsApp, Paystack, Wordfence, NVD and Telegram keys in Admin > Configuration >
  Integrations. Each is tested with the provider before it is accepted, stored encrypted, shown only as its last
  four characters, audited, and applied to all services within 30 seconds without a restart. `.env` stays the
  fallback; nothing needs to change in `.env` for this update.
- Telegram: entering the bot token is enough (bot name, webhook secret and webhook registration are automatic).

After the update: open Admin > Configuration; each integration shows "From server .env", "Configured here" or "Not
set". To move a key out of `.env`, save it on the page (it is tested), then optionally delete the line from `.env`
at the next maintenance window.

## Hardening and release tooling (Phases 9-10) - 2026-11-30

**Database migrations: none.** Rollback with `update.sh --rollback` is safe.

What changes for people:
- Nothing visible for customers apart from limits on rapid repeats of costly actions (vulnerability re-check 10/h per
  website, case log investigation 10/h, reports 20/h, clean-up confirmations 20/h per website).
- Staff: System Health shows the deployed commit and database schema, and new alerts for late daily jobs, unusable
  vulnerability data (Wordfence key set) and a Telegram token without webhook secret.

Under the hood:
- Quarantine refuses a `.cyberwatch-quarantine` folder that is not a plain folder (a symbolic link could point back
  into the website).
- Retention: daily scores 400 days; resolved persistence and remediated vulnerability findings 1 year; replaced plans
  180 days; cached releases/CVEs no website uses 30 days. The first nightly run after the update removes anything
  older (normally nothing yet).
- Dashboard reuses yesterday's score records and builds recommendations for the 10 weakest websites only.
- Regression guard: every customer table must have forced row-level security (CI fails otherwise).
- `deploy/scripts/update.sh` (new) and `app.cli health` now prints PASS/WARN/FAIL including release and security
  platform lines; warnings never fail the check (healthcheck.sh is unchanged).

After the update:
```bash
sudo bash /opt/cyberwatch/deploy/scripts/healthcheck.sh
```
Expect `PASS release commit <id>, database schema 0018`. WARN lines for optional parts (no Wordfence key, no Telegram)
are expected until those are set up. The first time, update.sh itself is not on the server yet: update once the usual
way, then use update.sh from then on:
```bash
cd /opt/cyberwatch && sudo -u cyberwatch git pull && sudo -u cyberwatch docker compose up -d --build
```
After that manual update the release line shows `commit unknown` (the commit is only passed in by update.sh), and
`--rollback` becomes possible from the first update made with update.sh (it records the history).

## Security intelligence platform (Phases 2-8) - deployed 2026-11-30

**Database migrations 0013-0018** (run automatically by the migrate service). Rollback across them needs the backup
taken before that update.

- **Vulnerability intelligence**: WordPress core, plugins and themes classified (vulnerable, potentially vulnerable,
  unsupported, outdated, unavailable, remediated) from wordpress.org, Wordfence Intelligence and NVD; daily refresh;
  Software & vulnerabilities tab. Settings: `CW_WORDFENCE_API_KEY` (free; without it vulnerability data shows as
  unavailable, never as safe), optional `CW_NVD_API_KEY`. Check: `python -m app.cli wordfence-check`.
- **Malware confidence and code risk**: built-in PHP code analysis with explanations, injected-line analysis of
  modified WordPress files, confidence tiers, persistence checks (ways back in); Threats & persistence tab.
- **Explanations, score, cleaned vs secured**: every incident explains what, where, why, how to fix, whether
  CyberWatch can fix it and how it is verified (technical and executive); website security score with daily history;
  cleaned and secured statuses with clean-up confirmations.
- **Remediation plans**: plan, run, verify per service request; permission fixes; quarantine outside the web root
  where the remediation login allows; Remediation Centre.
- **Investigation Centre**: timeline, linked leads with reasons, shared indicators, cases.
- **Dashboard and security profile**: security posture on the dashboard; printable website security profile.
- **Alerts and reports**: explanations in alerts; Telegram (optional: `CW_TELEGRAM_BOT_TOKEN`,
  `CW_TELEGRAM_BOT_USERNAME`, `CW_TELEGRAM_WEBHOOK_SECRET`, then `python -m app.cli telegram-setup`); score-drop and
  clean-up-result alerts; Security posture report.

Checks after that deployment (run in the api container: `sudo -u cyberwatch docker compose exec api python -m app.cli ...`):
`health`, `vuln-status`, `wordfence-check` (once the key is set), `telegram-setup` (once the bot is set).
