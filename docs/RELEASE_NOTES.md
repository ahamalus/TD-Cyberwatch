# Release notes

How to update: `sudo bash /opt/cyberwatch/deploy/scripts/update.sh` (backup, pull, rebuild, migrate, health check;
see DEPLOYMENT.md section 6). Roll back with `--rollback` (refused across database migrations: restore the backup
taken by the update instead).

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
