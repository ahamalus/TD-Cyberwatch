# Release notes

How to update: `sudo bash /opt/cyberwatch/deploy/scripts/update.sh` (backup, pull, rebuild, migrate, health check;
see DEPLOYMENT.md section 6). Roll back with `--rollback` (refused across database migrations: restore the backup
taken by the update instead).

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
