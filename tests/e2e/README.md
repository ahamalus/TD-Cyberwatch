# Browser end-to-end flows (Playwright)

Run against a live stack (SPA + API + queue worker + processing service). They upload real files, run real jobs and
verify the **downloaded outputs** (page order, annotations, redaction, signature text, ZIPs), plus the signature
request → public signer → completed workflow and audit trail.

```bash
./tests/e2e/make-fixtures.sh
# core.e2e.js registers a fresh user; editors.e2e.js needs a verified Business-plan user:
#   E2E_EMAIL / password correct-horse-123 (create with tinker or Admin → Users)
BASE=http://localhost:5173 node tests/e2e/core.e2e.js
BASE=http://localhost:5173 E2E_EMAIL=pro@metastudio.test LARAVEL_LOG=backend/storage/logs/laravel.log node tests/e2e/editors.e2e.js
```
`editors.e2e.js` reads the signer link from the mail log, so run it with `MAIL_MAILER=log`.
Requires `playwright` (Chromium) and `python3` with PyMuPDF for output verification.
