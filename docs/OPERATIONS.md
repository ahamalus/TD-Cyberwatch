# Operations runbooks and troubleshooting

## Daily checks
- **Ops → Security Overview**: queued/running/failed jobs, stale jobs, failing connections, alerts.
- **Ops → Worker Health**: worker heartbeats (< 60 s), scheduler heartbeat (< 3 min), queue depth, disk, backup age.
- `python -m app.cli verify-audit` (cron) — non-zero exit means the audit chain was altered: escalate.

- **Backups**: `sudo bash /opt/cyberwatch/deploy/scripts/healthcheck.sh` shows a `backup` line. The Windows host log
  `C:\ProgramData\CyberWatch\backup-pull.log` shows the daily off-server copy. Setup and drills: DEPLOYMENT.md §5.

- **Malware scanner**: the `malware scanner` line of `healthcheck.sh` (engine, signature version and age, YARA rules).
  Signatures older than 3 days or an unreachable scanner turn it red; scans then report files as "not scanned".
  Check the container with `docker compose logs --tail 50 clamav`. The first start downloads about 300 MB of signatures.

- **How file scans read content**:
  - **Full pass:** downloads and hashes every file. This happens on the first scan, and again at least every
    `CW_FULL_CONTENT_CHECK_DAYS` (default 7) to catch files altered with a forged modification time.
  - **Incremental scan:** in between, files whose size and modification time did not change keep their hash
    and malware verdict, so they are not downloaded again.
  - **Time limit:** a full pass that reaches the per-scan time limit (`CW_SCAN_MAX_SECONDS`, 1 hour) resumes
    automatically 5 minutes later, keeping what it has done (at most 12 runs in a row).
  - **Speed:** cPanel reads `CW_CPANEL_PARALLEL_READS` files at a time (default 4) over one kept-alive
    connection.
  - **PHP `error_log` files** are excluded by default.
  - **Progress** is shown on running scans.

- **Official checksum verification (WordPress)**:
  - **What it checks:** scans read `wp-includes/version.php` and plugin headers, then compare files with the
    checksums wordpress.org publishes for that exact release. Core lists come from `api.wordpress.org`
    (MD5) and plugin lists from `downloads.wordpress.org` (MD5 and SHA-256).
  - **Results:** each file is **Genuine**, **Modified** or **Not in release**; see the "Official release"
    column of the file inventory and the website's **Software** tab.
  - **Genuine files:** YARA matches are recorded on the file but not raised as incidents. A ClamAV hit on a
    genuine file is still raised, at medium severity, marked as a probable signature false positive.
  - **Incidents raised:** a modified core file (high); any file inside `wp-admin/` or `wp-includes/` that is
    not part of the release (high for code, medium otherwise); and plugin files that differ from wordpress.org
    (one medium incident per plugin). Changes to bundled `wp-content/` themes and plugins are never reported
    as core tampering.
  - **Updates:** a change whose new content matches the official release (a WordPress or plugin update) is
    not reported as a suspicious change.
  - **Caching:** checksum lists are cached per release in `vendor_checksums`. "Not found" answers are
    retried after 3 days and errors after 6 hours.
  - **When wordpress.org is unreachable:** files are simply not verified. They are never assumed genuine, and
    heuristics apply as normal.
  - **To turn it off:** set `CW_VENDOR_CHECKSUMS_ENABLED=false`. Versions are still detected.

- **YARA rule self-test (daily, 03:41 UTC)**:
  - **What it does:** the rules are run over the official downloads (`downloads.wordpress.org`) of the
    WordPress core and plugin versions found on monitored sites: the 5 most common core versions and 25
    plugins. Archives are read in memory only.
  - **When a rule misfires:** a rule that matches any genuine file is quarantined for the current rule set.
    Its matches are ignored everywhere.
  - **How admins see it:** the `rule self-test` line of `healthcheck.sh` turns FAIL, System Health shows a
    high alert, and Ops → Malware lists the matched file and text.
  - **To fix:** correct the rule in `backend/app/monitoring/yara_rules/webshells.yar`, add a regression
    sample to `tests/test_malware.py`, then deploy. The new rule set gets a new version, which ends the
    quarantine; the next self-test checks it again.
  - **Run it now:** `docker compose exec worker-monitoring python -m app.cli rules-selftest`.

- **Learning from false positives (content approvals)**:
  - **How to approve:** when closing a file finding as a false positive (single or bulk), keep "Don't alert again
    for this exact file content" ticked.
  - **What it creates:** a suppression rule for that website, rule, exact path and SHA-256. The same bytes at
    the same path stop alerting for that rule.
  - **What still alerts:** any edit to the file, the same content at another path, and other rules.
  - **Records:** each approval is added to the incident history and the audit log (`suppression.content_approved`).
  - **Where to see them:** Notifications → Suppression rules, marked "this content only". Disable one there to
    alert on that content again.

- **Access-log analysis**:
  - **When it runs:** only where the hosting connection has *verified* log access. The connection test must
    read a real access log and recognise its format: combined or common format from Apache, LiteSpeed or
    nginx, with an optional virtual-host prefix.
  - **Where it looks:** on cPanel, `~/access-logs` (live logs) and `~/logs` (daily gzip archives) are tried
    unless log folders are set on the connection; on SFTP, the configured log folders.
  - **Hosts that jail accounts:** on hosts using CloudLinux CageFS (for example trustdata.ng's host),
    `~/access-logs` points outside the account and the API cannot follow it. Only the archives in `~/logs`
    work there, so findings arrive after the control panel's daily statistics run, not within the hour.
    Turn on *Metrics → Raw Access → Archive logs in your home directory at the end of each stats run*.
    Archives untouched for 7 days (previous months) are not analysed, and an unchanged archive is not
    downloaded again.
  - **Which files:** only the website's own files, matched by host name (for example
    `example.com-ssl_log`). Compressed archives are skipped.
  - **How often:** hourly by default; set it in Website → Monitoring → Access-log analysis.
  - **How much is read:** only new lines, with a byte position per file. A rotated or truncated log is
    detected and read again from the start. At most 20 MB per file per run; the rest follows next run.
  - **The first run** reads the whole current log, so it can report events from earlier the same day.
  - **Incidents raised (category *Log activity*):**
    - *flagged file accessed*: a file CyberWatch flagged was used. The file must have a malware verdict, an
      open suspicious-file incident, or be planted in core folders. Critical when the antivirus confirmed
      malware. Traffic to a merely *modified* core file such as `wp-login.php` is not counted: the file scan
      reports the modification, and normal visitors use those files.
    - *PHP executed from uploads*: high.
    - *sensitive file served*, such as `.env`, `.git/config`, `wp-config.php` backups or SQL dumps: high.
    - *password guessing*: 20 or more failed `wp-login.php` or `xmlrpc.php` POSTs from one address. Medium,
      or high if a login from that address then succeeded.
  - **Not alerted:** probes for files that don't exist are only counted in the job summary.
  - **What evidence keeps:** up to 20 log lines and the addresses involved. Raw logs are not stored.
  - **If the hosting panel clears logs:** cPanel's "delete logs after statistics processing" means lines older
    than about a day may be gone. Keep the interval at hourly or shorter.

- **Audit-trail anchors (tamper evidence)**:
  - **What they do:** the audit trail is a hash chain, so editing one event breaks it. Someone with full
    server access could still rewrite the *whole* chain. Anchors record the chain's head (`CWANCHOR v1 seq=…
    hash=… at=…`) **off the server**: in every nightly backup set (`audit-anchor-<stamp>.txt`, which the
    Windows host copies and keeps indefinitely) and by daily email to `CW_AUDIT_ANCHOR_EMAILS`.
  - **Who should receive the emails:** use a mailbox that server administrators cannot edit, for example a
    director's mailbox.
  - **To prove the trail was not rewritten:** collect saved anchors (backup files and/or the emails pasted into
    one text file) and run
    `docker compose exec -T api python -m app.cli verify-audit --anchors - < anchors.txt`. Every line must
    say OK. A FAIL means history before that point was changed.
  - **Health:** `healthcheck.sh` shows an `audit anchor` line, which fails if no anchor was published in the
    last 36 hours. If the chain itself is broken, no anchor is published and the recipients are emailed an
    alert.

## Monitoring staff and the NOC wall

**Adding people who watch the platform:** Administration → *Access control* → **Add staff member**. Pick a role:

| Role | For | Can |
|---|---|---|
| NOC Monitor | Screen watchers, junior staff | Read-only: NOC wall, security overview, scan queue, incidents list, worker health |
| Security Operations Analyst | SOC staff who act on findings | The above, plus retry/cancel jobs, act on incidents, hosting diagnostics |
| Platform Administrator | Managers | Everything, including staff and customers |

They receive an email to set a password and must enrol MFA before anything works. No platform role opens a
customer's files, evidence or incident details; that still needs the customer's managed-service grant. From the
same page, **Disable** signs a leaver out everywhere at once (the last platform administrator cannot be
disabled), and **Resend invite** sends a fresh set-password email to someone who has never signed in.

**NOC wall** (Operations → *NOC Wall*, the start page for monitoring-only staff): every monitored website across
all organisations, worst first, refreshed every 15 seconds, with a *Full screen* button for a wall display.
Each site is **Down** (failing availability checks), **Incident** (open critical/high incident), **Degraded**
(slow, TLS expiring or invalid, last file scan failed, or its hosting connection failing), **Operational**,
**No data yet** or **Paused**, with the reasons, 24-hour uptime, response time, TLS days left, last scan and open
incident counts. Hosting connections are listed underneath, failing ones first. Demo organisations are hidden
unless *Include demo data* is selected.

## Service desk (cleanup and other services)

Customers order services under **Support & services**: malware cleanup, fixing a broken site (white screen,
errors, forms, checkout), migration, maintenance tasks and speed optimisation, or ask a question. From an open
incident, **Ask Trust Data to fix this** pre-fills a request. Staff work them in **Operations → Service Desk**
(roles: platform administrator, SOC analyst, managed-service operator, support agent).

| Plan support level | First reply (normal priority) | Finish | Service requests included / month |
|---|---|---|---|
| standard | 24 h | 5 days | 0 (priced per request) |
| priority | 8 h | 3 days | 2 |
| dedicated | 4 h | 2 days | 5 |
| managed | 2 h | 1 day | unlimited |

Urgent requests get a quarter of these times, high half, low double. A plan can override them with the
entitlements `sla_response_hours`, `sla_resolution_hours` and `service_tasks_per_month` (Administration → Plans).
Requests beyond the allowance are marked **Quote**: agree the price with the customer before starting, then set
it under *Billing* on the request.

**Working a request:** assign it (or *Assign to me*), reply to the customer (the first reply stops the response
clock), use **internal notes** for anything the customer should not see, tick the checklist, log time, and write
the **report** (what you found, what you did, how you checked, recommendations). A service request cannot be
resolved without the report. The customer then confirms and closes it.

**Getting authorisation:** on a service request, the workbench's *Customer authorisation* panel has **Request
authorisation**: write the exact scope of what you will change (a default for the request type is filled in) and
send it. The request moves to *Waiting for customer*; the requester and every organisation owner are emailed; the
customer's request page shows the proposal at the top with the scope pre-filled, and an owner authorises it (as
proposed, or narrowed). Only owners can authorise. Each incident can have only one active request: a second one
is refused and the customer is taken to the existing request.

**Access rules:** staff with the service-desk role read requests themselves, but **never change a site or look at
its monitoring data until the customer authorises the work** on the request page. Authorisation plus an assigned
engineer automatically creates a 14-day access grant for that engineer (recorded in the audit trail with the
customer's authorisation as its basis); it is revoked when the request is closed or cancelled, or when the
engineer is unassigned. Set `CW_SUPPORT_EMAILS` to a shared inbox to be told about new requests as well.

### Investigating how the attacker got in

On an authorised request, the assigned engineer clicks **Run investigation** (panel *Investigate entry point*). It
runs in the background (seconds to a few minutes) and is read-only:
1. **Malicious files and when they appeared**: malware-scan hits, files not part of the WordPress release, scripts
   in upload folders and files named in the request's incidents, with their modification time (or when CyberWatch
   first saw them, if earlier; attackers can fake modification times).
2. **Requests around each file** (30 minutes before to 5 minutes after) from the access logs and the `~/logs`
   archives: POST requests, plugin/theme scripts, login, XML-RPC, REST API, admin-ajax, plugin/theme upload and
   editor pages. Requests from the attacker's addresses are highlighted.
3. **Who used the files** and **each attacker address's first requests**, which often show the way in.
4. **WordPress core, plugins and themes** with their vulnerability classification (see *Vulnerability
   intelligence* below).
5. **Most likely explanations**, ranked: WordPress login with a valid password, exploited plugin/theme, upload or
   edit through the dashboard, an earlier planted script, or *no web request explains it* (stolen FTP/cPanel
   credentials, another site on the same account). **Add to report** copies the summary into the report.

It can only explain what the logs contain: hosts keep a limited history, so investigate soon after an incident.

### Alerts: explanations, Telegram, score drops and clean-up results

Incident alerts (email and Telegram) now carry the incident's explanation: why it matters and how urgent it is, what
to do, whether CyberWatch can fix it, and how the fix is confirmed. WhatsApp keeps its approved short template.

**Telegram** (optional). Owner, once: create a bot with @BotFather, set `CW_TELEGRAM_BOT_TOKEN`,
`CW_TELEGRAM_BOT_USERNAME` and a long random `CW_TELEGRAM_WEBHOOK_SECRET` in `/opt/cyberwatch/.env`, restart, then:

```bash
sudo -u cyberwatch docker compose exec api python -m app.cli telegram-setup
```

It checks the token and registers the webhook (`/api/v1/webhooks/telegram`, accepted only with the secret). Each
person then connects their own chat in **Settings > Profile > Telegram alerts** (a one-time link valid 15 minutes;
pressing Start in the bot links it); `/stop` in the chat or **Disconnect** removes it. Alert policies send to
Telegram when it is one of their channels; if Telegram refuses (bot blocked), the alert falls back to email when the
policy allows. `python -m app.cli telegram-test CHAT_ID` sends one test message.

**Score drops and clean-up results.** Alert policies also have *Also alert when*: a website's security score drops by
10 points or more since its last earlier daily record (once per website per day, with the main reasons and what to
do), and a remediation plan's verification finished (verified clean, or problems remain). These go by email and
Telegram to the policy's recipients for its websites (not WhatsApp, which needs an approved template per message type).

**Security posture report** (Reports): per website, the score now and at the start of the period and how it changed,
malware and secured status, vulnerable/unsupported and outdated software, risky files, open ways back in, open
incidents and the last clean-up result; the PDF opens with an overview (average score and change, grades, infected
and not secured), clean-up and remediation in the period, and what to do next.

### Security dashboard and website profile

The customer **Overview** has a *Security posture* section: average score and grade spread, the 30-day trend, how many
websites are infected or not secured, vulnerable/unsupported software and open ways back in, every website ranked
weakest first (score, 7-day change, malware and secured status, main issue) and the most important actions across
sites. Each website has a **Security profile** (button on the website page; link from the dashboard): score and
history, how the score is made, cleaned/secured checks, what to do next (priority, why, and whether CyberWatch can do
it), risky files and ways back in, software issues, open incidents, remediation plan and cases, monitoring coverage
and recent activity. **Print or save as PDF** prints the page without navigation. The websites list shows each
website's grade and score. Staff see grade counts and infected/not-secured totals on the Security Operations
overview (no names).

### Investigation Centre

Customers (and staff through an access grant) open **Investigations** in the Respond menu:
- **Leads**: findings CyberWatch linked together because they share a file, an attacker address or file content, a
  file sits in a plugin/theme with an open known vulnerability, or two serious findings on one website happened
  within 30 minutes. Each lead shows why every link was made and the most likely explanation (attack through a
  vulnerable plugin, guessed/stolen password, uploaded script, backdoor left behind, tampered official files).
  Outages, certificate and connection problems are listed on the timeline but never linked.
- **Timeline**: incidents, flagged file changes, risky code, ways back in, vulnerabilities, fixes, investigations and
  clean-up confirmations of the last 90 days, filterable by website and kind.
- **Cases**: open a case from a lead (or hand-picked findings): notes, an entry-point investigation of the website's
  access logs (read-only), and a conclusion, required to close it.
- **Shared indicators**: addresses, file contents and file names found on more than one of the organisation's
  websites.

Staff see an **Investigation Centre** in Security Operations: addresses and malicious files seen in two or more
organisations, as counts only (never which organisations), and every organisation's open cases.

### Remediation plans and the Remediation Centre

On an authorised service request, the assigned engineer (with an active access grant) clicks **Build plan** in
*Remediation plan*. The plan lists every step from the latest findings, in a safe order: investigate the entry point
(while evidence is in place), quarantine backdoors and unexpected files, restore official WordPress files, remove
group/world write permission from world-writable files and folders, then manual steps: configuration lines
(`.htaccess`, `.user.ini`, `wp-config.php`), component updates (**blocked** until the WordPress plugin connector
exists: update from the WordPress dashboard and mark done) and, last, passwords and keys (confirmed on the website's
Overview). **Run automated steps** runs them through the same safeguards as single fixes (fingerprint/mode check,
encrypted copy, undo). **Verify** starts a scan; when it completes every step is marked *verified*, *still present*,
*came back* or *not verifiable*, the plan becomes *Verified* or *Needs attention*, incidents about files whose fix is
confirmed are resolved, and the outcome is posted on the request. **Rebuild** replaces the plan with one from the
latest findings. The customer sees the plan and outcomes read-only on their request.

**Quarantine** moves the file to `.cyberwatch-quarantine/` next to the website folder (outside the web root,
renamed `*.quarantined`, read-only) when the remediation login's folder contains the website folder (website
*Document root* set, e.g. `public_html`, under a remediation root such as `/home/account`); otherwise it removes the
file. An encrypted copy is kept either way, and undo moves or writes it back.

The **Remediation Centre** (Operations menu) lists every plan with progress and verification outcome.

### Security score, cleaned and secured

The website **Overview** shows a 0-100 security score (grade A-F) with the deductions that explain it (Technical) or
a plain summary (Summary), and a 90-day history (recorded after every scan and daily at 05:11 UTC). Deductions,
each capped: malicious/risky files (confirmed 40, likely 25, suspicious 8), open persistence findings (critical 20,
high 12, medium 5), software (vulnerable 15, unsupported 8, potentially vulnerable 5, outdated 2, +10 per
vulnerability known to be exploited), other open incidents, outage/certificate problems, and an unfinished clean-up
after a compromise (10). A website never checked has no score.

**Cleaned** and **Secured** are separate. Cleaned: no active malware, confirmed by a scan in the last 8 days (and
after any fix). Secured: also no vulnerable/outdated software, no persistence findings, and, after a compromise in
the last 180 days, passwords/keys changed and the entry point identified. Those two cannot be measured: the customer
or engineer records them with **Confirm steps done** (stored with name, role and date; only confirmations made after
the compromise count). Cron jobs, administrator accounts and database injections stay *not checked*, so the best
status today is "Secured: not verified - ... not checked"; CyberWatch never shows "secured" while a check is blocked.

Each incident has an **Explanation**: what, where, why it matters, how to fix, whether CyberWatch can fix it (and
how), how the fix is verified; the Executive view gives the business impact, the decision needed and the urgency.

### Malware confidence, code risk and persistence checks

The website's **Threats & persistence** tab lists every file with a finding and how confident it is:
*Confirmed malicious* (antivirus signature, or critical code risk confirmed by a YARA rule), *Likely malicious*
(critical code risk; or high code risk plus YARA, code injected into an official file, or a location where scripts do
not belong), *Suspicious* (YARA alone, high code risk alone, medium code risk in such a location), *Low risk*.

The code analysis (`app/analysis/code_risk.py`) runs on CyberWatch's server only and never executes anything. It
reads new or changed PHP files during the scan (comments ignored) and reports indicators (code or commands from web
requests, decode-and-run, remote includes and payloads, file writes from requests, hidden administrators, login
bypasses, changes inside login code, obfuscation), a 0-100 score, the lines and functions involved, the impact, how
to fix it and whether a false positive is plausible. For WordPress core/plugin files that differ from the official
release, only the injected lines are analysed (the official copy is fetched and checksum-verified). Incidents are
opened for new *Likely*/*Confirmed* code findings not already alerted by ClamAV/YARA, and for injected code rated
High or Critical.

Persistence checks (ways back in): auto-prepend files, `.htaccess` handlers that run images as PHP, conditional or
external redirects, extra includes in `wp-config.php`, must-use plugins, PHP in uploads, quarantined files that came
back. Cron jobs, administrator accounts and database injections show **Not checked** until database or WordPress
plugin access exists. High/critical findings open incidents (category *suspected compromise*); a finding is
resolved when its file is read again without it, or the file is gone.

### Vulnerability intelligence

Every WordPress core, plugin and theme found by file scans is classified on the website's **Software &
vulnerabilities** tab: *Vulnerable* (installed version in a known vulnerability's affected range), *Potentially
vulnerable* (version or range could not be compared), *Unsupported* (closed on wordpress.org), *Outdated*,
*Information unavailable*, *Remediated* (a vulnerability that no longer applies; kept 30 days), or *No known issues*.
Findings are kept per vulnerability: open, then remediated with the reason (updated, removed), reopened if the
vulnerable version comes back.

Sources, each failing on its own (status per source on the tab and at `GET /api/v1/admin/vuln-intel`):
- **wordpress.org**: latest versions and closed plugins (public, no key).
- **Wordfence Intelligence API v3**: known vulnerabilities, with descriptions, CVSS, CWE and remediation advice.
  Key: Admin > Configuration > Integrations (or `CW_WORDFENCE_API_KEY`), sent only as `Authorization: Bearer`.
  Endpoints: `https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production` (default) and
  `.../v3/vulnerabilities/scanner` (lighter, used automatically when the production feed exceeds
  `CW_WORDFENCE_MAX_FEED_MB`, 400 MB; or force it with `CW_WORDFENCE_FEED=scanner`). Wordfence removed v1 and v2
  (they answer HTTP 410 "the requested version of this API has now been removed"): a 410 means an old API address,
  never a bad key. Without a key, or if the last successful sync is older than `CW_VULN_INTEL_MAX_AGE_HOURS` (72),
  components show *Information unavailable*, never "safe", and open findings are not closed for lack of data.
  - **Wordfence allows about one feed download per key every 30 minutes** (more answer HTTP 429 "API key limit
    exceeded", without a Retry-After; measured 2026-11-29). CyberWatch therefore downloads once per action:
  - **Save and test** downloads the feed once (about 14 MB, a few seconds) and accepts the key only if Wordfence
    answers HTTP 200 with valid vulnerability records; a rejected key never replaces a working one. The download is
    handed to the checks worker through the `intel` volume and imported in the background (no second download).
    Wordfence emails a warning, then suspends keys that keep exceeding this. CyberWatch therefore keeps a hard
    per-key budget shared by the API, workers and CLI: at most one request per key every
    `CW_WORDFENCE_MIN_INTERVAL_MINUTES` (35), and none for an hour after Wordfence answers HTTP 429. Anything over
    the budget (Retest, Sync now, a retry, an investigation needing data) is held back without sending, and the card
    shows when the next request is allowed. A rate-limited sync retries after 40 min, 1 h, 2 h and 4 h, never
    before the allowance returns. A new key has its own allowance.
  - **The card** shows connection status, API version and feed, key status, last successful test, last sync, number
    of records imported and the last API error, with **Retest connection**, **Sync now** and **Update API
    configuration**.
  - **Errors**: 400 invalid request, 401 key missing/invalid, 403 access denied, 404 wrong address, 410 retired API
    version, 429 rate limited, 5xx Wordfence unavailable. 5xx is retried at once (3 attempts); 429 and lasting
    failures reschedule the sync (see above); a failed sync keeps the previous data. Logs record endpoint, status, Wordfence's message and time,
    never the key.
  - **Cache**: one central copy of the feed (`vulnerability_records`) for all websites; scans, pages and reports never
    download it. It is replaced by the daily sync (04:23 UTC) or **Sync now**, and reused if younger than
    `CW_WORDFENCE_CACHE_HOURS` (20) when something only needs current data.
- **NVD**: CVSS and CISA *known exploited* flags for CVEs of open findings. `CW_NVD_API_KEY` is optional (raises the
  rate limit from 5 to 50 requests per 30 s).

The refresh runs daily at 04:23 UTC on the checks worker (caught up after power cuts) and each website is
re-evaluated after every file scan. Commands (run in the API container):

```bash
python -m app.cli wordfence-check   # validate the live Wordfence feed against the adapter; prints PASS/FAIL
python -m app.cli vuln-refresh      # refresh all sources now and re-classify every website
python -m app.cli vuln-status       # state of each source
```

After setting the Wordfence key for the first time, run `wordfence-check` (add `--feed scanner` to check that feed); if it reports FAIL, the feed format
differs from what the adapter expects: send the output (it contains no key) to the developers.

### Fixing files (remediation)

For WordPress sites, the engineer can fix files from the request's **Fix files** panel instead of editing the
server by hand:
- **Restore official**: a core or plugin file that differs from the official release is replaced with the
  official copy from wordpress.org, which is accepted only if it matches the published checksum.
- **Quarantine**: a file that should not exist (planted in `wp-admin`/`wp-includes`/a plugin, or flagged by the
  malware scan) is removed from the server. Core and plugin files are never quarantined (restore them instead).

Preconditions, all enforced by the API: the customer has set up **Remediation access** on the hosting connection
(a separate SFTP login with write permission; the monitoring login stays read-only); the request is open and
authorised; you are its assigned engineer with an active access grant; and the file still has the fingerprint
shown (if it changed on the server since the last scan, nothing is changed: rescan and review again).

Every change keeps an encrypted copy of the original for 90 days, is read back to confirm, is written to the
audit trail and the request timeline, and starts a rescan. **Undo** (engineer, or the customer's owner on the
request page) puts the original back, but only if the file was not changed again in the meantime.

Not automated yet (do by hand, record in the report): database cleanup (injected posts/options, rogue admin
users), password and WordPress key rotation, custom theme files, and anything on non-WordPress sites.

### Controlled changes (updates, disable, remove, quarantine)

On a service request, **Controlled changes** lists vulnerable plugins/themes with the suggested version, and lets
the assigned engineer propose: a wordpress.org plugin or theme update, disabling or removing a plugin/theme,
quarantining files or a folder, or permanently deleting earlier quarantined items. Same preconditions as Fix files
(remediation access, open authorised request, assigned engineer with an active grant), plus:
1. The customer (owner, admin or security lead) approves **that exact change** in Remediation approvals, after
   recent backup evidence is on file: **Check cPanel backups** (cPanel API connections) or the owner's own
   confirmation. High-risk changes need the website name typed; purges need "PERMANENTLY DELETE".
2. **Execute** runs only if the website still matches what was approved; otherwise the approval is withdrawn and the
   customer must approve the updated proposal. Each step is shown on the change page as it happens.
3. If a step fails after files changed, the change is rolled back automatically and verified. "FILES INSTALLED –
   AWAITING WORDPRESS DATABASE UPGRADE" means the customer must run the database update in WordPress admin and
   confirm it; CyberWatch never touches databases.
4. The next scan verifies the result (version, vulnerabilities, removed items absent, website responding).
   **Roll back** (engineer or customer) restores the archived state and checks every file.

Premium plugins (not on wordpress.org) are never downloaded from anywhere else: update them manually from the
vendor account. If a rollback fails, the change page lists recovery steps; restore from the site's own backup.

A change left "executing" or "rolling back" for 30 minutes (e.g. a worker restart mid-change) is marked
**Interrupted** by the stale-job sweep: check the website, then roll back from the change page or follow its recovery
steps. Pre-change archives are kept 90 days after completion. Auditors see every change, read-only, in Admin >
Remediation history; the customer's list and CSV export filter by component, severity, administrator and dates.

## Investigating a website that keeps failing availability checks
```
sudo -u cyberwatch docker compose exec api python -m app.cli availability-report example.com 3
```
(use any part of the hostname). It lists the last N days' checks grouped by result and cause, failures by hour,
and runs a live check. Reading it:
- `timeout` / `connection_failed` at random times: real instability at the host; scattered single failures are
  now retried after 20 s before counting.
- Failures clustered at the same hours each day: host backups or resource limits (CPU/entry processes) at those times.
- `blocked_by_firewall` (Imunify360, Cloudflare, ModSecurity, Sucuri, Wordfence, CAPTCHA): the site is fine but
  is blocking our checker; ask the host or site owner to allow-list User-Agent `TrustData-CyberWatch-Monitor` /
  the server's public IP. These show as *Degraded*, never *Down*.
- `http_status` 5xx: the site itself is returning errors (PHP errors, database down, resource limits).

## Database size

Each file scan records its summary and the changes it found (kept for the plan's retention period). The full
per-file list of a scan is kept only for the website's approved baseline and its 3 most recent scans, which is
all that comparisons and baseline approval need; older lists are removed when the next scan finishes. To see what
uses space:
```
sudo -u cyberwatch docker compose exec db sh -c 'psql -U "$POSTGRES_USER" "$POSTGRES_DB" -c "select relname, pg_size_pretty(pg_total_relation_size(relid)) from pg_statio_user_tables order by pg_total_relation_size(relid) desc limit 10;"'
```
PostgreSQL reuses freed space automatically but does not shrink its files. To give space back to the disk once
(locks the table for a minute or two; scans wait), run in a quiet hour:
`sudo -u cyberwatch docker compose exec db sh -c 'psql -U "$POSTGRES_USER" "$POSTGRES_DB" -c "VACUUM (FULL, ANALYZE) file_snapshot_entries;"'`

## Power cuts and unclean shutdowns

After an outage the containers restart on their own (`restart: unless-stopped`) and PostgreSQL recovers from its
write-ahead log. Missed work catches up without action:
- **Backups** are checked hourly (`/etc/cron.d/cyberwatch-backup`, `backup.sh --if-older-than 23`): the backup runs
  as soon as the newest one is over 23 hours old, so within an hour of power returning. Servers set up before this
  change still have the old nightly-only line; update it once with:
  `sudo sed -i 's|^17 2 \* \* \* \(.*backup.sh\)|17 * * * * \1 --if-older-than 23|' /etc/cron.d/cyberwatch-backup`
- **Daily jobs** (retention cleanup, audit anchor, rules self-test) that missed their time are started by the
  scheduler's catch-up check (every 15 minutes, once a job is over 26 hours late).

To reduce outages: put the Windows host on a UPS whose software shuts the host down cleanly on low battery, and set
the VM to shut down cleanly and start automatically with the host:
`Set-VM -Name cyberwatch -AutomaticStopAction ShutDown -AutomaticStartAction Start -AutomaticStartDelay 60`.

## Common problems

| Symptom | Likely cause | Action |
|---|---|---|
| "No monitoring worker heartbeat" | Worker container stopped | `docker compose ps`; `docker compose logs worker-monitoring`; restart |
| "Scheduler heartbeat is stale" | Beat stopped | `docker compose restart scheduler` (run exactly **one** scheduler) |
| Jobs stuck in *queued* | Workers down, Redis unavailable, or per-tenant concurrency limit | Check Redis health; stale-job recovery re-dispatches after 10 min |
| Jobs *failed* with `worker_lost` | Worker crashed mid-job | Check memory (scan limits), retry from Scan Queue |
| Many `timeout` / `connection_refused` | Provider outage or firewall | Check from the worker host with `nc -vz host 22`; increase connector timeouts in Admin → Connectors |
| `host_key_mismatch` | Server rebuilt or MITM | Contact provider; customer re-trusts key after confirmation |
| Notifications `unconfigured` | SMTP/WhatsApp env not set | Configure per INTEGRATIONS.md, then Admin → Messaging → Retry |
| Payments stuck *initialized* | Customer abandoned checkout or webhook blocked | Admin → Payments → Re-verify |
| 502 from web | API container unhealthy | `docker compose logs api`; `/api/v1/health/ready` |

## Incident response (customer security incident)
1. Confirm the finding from evidence (hashes, timestamps). Heuristic ≠ confirmed compromise.
2. Contact the customer's security lead; open/attach a support ticket.
3. With a managed-service grant, record analyst findings as incident notes.
4. Any remediation (file removal, password resets on hosting) requires recorded customer approval on the ticket and is performed by the customer or authorised staff outside CyberWatch.
5. After remediation, run a scan; approve a new baseline only when all changes are explained.

## Integration keys (Admin > Configuration)
Platform admins set the SMTP, WhatsApp, Paystack, Wordfence, NVD and Telegram keys in **Admin > Configuration >
Integrations** instead of editing `.env`:
- **Save and test** sends the values to the provider first (Wordfence feed, NVD lookup, Telegram `getMe`, WhatsApp
  phone number, SMTP login, Paystack balance). A rejected key is not saved; the reason is shown and audited.
- Secrets are encrypted with `CW_CREDENTIAL_KEYS` (not hashed: CyberWatch must send them to the provider) and never
  shown again, only their last four characters. Leave a secret field empty to keep the saved value.
- Saved values take precedence over `.env` and reach the API, workers and scheduler within 30 seconds, no restart.
  **Remove (use .env)** goes back to the `.env` value.
- Telegram needs only the bot token: the bot name is read from Telegram, a webhook secret is generated and the
  webhook is registered automatically (no `telegram-setup` needed).
- Database/Redis passwords, `CW_SECRET_KEY`, `CW_CREDENTIAL_KEYS` and the public URL stay in `.env`.
- Every save, rejection and removal is in the audit trail (`admin.integration_*`, never the key itself).

## Credential key rotation
1. `python -m app.cli generate-key k2`; set `CW_CREDENTIAL_KEYS=k2:<new>,k1:<old>`; restart all backend services.
2. `python -m app.cli rotate-credentials` (re-encrypts hosting credentials, MFA secrets, payment authorizations and integration keys saved in Admin > Configuration).
3. After a verified backup, remove `k1` from the list and restart.

## Retention
Nightly task prunes non-baseline snapshots older than the plan's `retention_days` (keeping the 5 most recent per website), availability/TLS history and delivered notifications. Audit events and incident evidence are retained.

## Alerting on infrastructure
**Platform alerts (built in).** When a System Health alert (no worker, scheduler stale, database or Redis down,
disk above 85%, no recent backup, malware scanner down, a quarantined rule) lasts more than 3 minutes, CyberWatch
emails every active staff member whose role can read platform health (administrators, SOC analysts, NOC
monitors, auditors) plus `CW_PLATFORM_ALERT_EMAILS`. Reminders: every 2 h (critical), 6 h (high), 24 h
(medium); one "Resolved" email when it clears. The check runs inside the API process, not Celery, and sends
over SMTP directly, so it still works when workers, the scheduler or the notification queue are down. If the
database itself is unreachable, only `CW_PLATFORM_ALERT_EMAILS` can be told (hourly), so set at least one
address there. *Ops → Worker Health → Platform alerting* shows the recipients, open alerts and a **Send test
alert** button.

**External check (set this up too).** Nothing inside a server can report that the server is off. Point a free
uptime service (Cloudflare Health Checks, UptimeRobot, Better Stack) at
`https://cyberwatch.trustdata.ng/api/v1/health/ready` every 5 minutes, alerting the same people.

`/api/v1/health/ready` (DB + Redis) is suitable for that external uptime monitor. System Health alerts list critical conditions; wire them to your on-call channel by polling `/api/v1/ops/health` with a staff session or by log-based alerts on `worker_heartbeat_failed`, `job_failed`, `unhandled_error`.
