"""Integration keys managed from Admin > Configuration instead of the server's .env.

Keys are **encrypted**, not hashed: CyberWatch has to send the real key to the provider on every call, which a hash
would make impossible. They are encrypted with the credential vault (``CW_CREDENTIAL_KEYS``, AES-GCM, associated data
bound to the integration and field), stored in ``platform_settings`` under ``integration:<name>``, and never shown
again: the admin sees only the last four characters, who set it and when.

Every change is **tested against the provider before it is accepted** (a failed test saves nothing) and recorded in
the audit trail without the values. A value set here takes precedence over ``.env``; removing it falls back to
``.env``. API and worker processes pick changes up within ``REFRESH_SECONDS`` (each process re-reads them on its next
request or task after that interval).

What stays in ``.env`` on purpose: database and Redis passwords, ``CW_CREDENTIAL_KEYS`` (the key that encrypts these
values cannot be stored with them), ``CW_SECRET_KEY`` and the public URL.
"""

from __future__ import annotations

import base64
import secrets
import smtplib
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import CredentialVault, EncryptedBlob, get_vault
from app.core.logging import get_logger
from app.db.base import utcnow
from app.models import PlatformSetting

log = get_logger("integrations")

REFRESH_SECONDS = 30
PREFIX = "integration:"


@dataclass(frozen=True)
class Field:
    name: str
    setting: str  # attribute on Settings
    label: str
    secret: bool = False
    required: bool = True
    kind: str = "text"  # text | int | bool


INTEGRATIONS: dict[str, dict[str, Any]] = {
    "wordfence": {"label": "Wordfence Intelligence", "purpose": "Known vulnerabilities in WordPress core, plugins "
                  "and themes (free key from wordfence.com).",
                  "fields": [Field("api_key", "wordfence_api_key", "API key", secret=True)]},
    "nvd": {"label": "NVD (CVE details)", "purpose": "CVE scores and known-exploited flags; the key raises the rate "
            "limit (optional, free from nvd.nist.gov).",
            "fields": [Field("api_key", "nvd_api_key", "API key", secret=True)]},
    "telegram": {"label": "Telegram bot", "purpose": "Security alerts in Telegram. Paste the token from @BotFather; "
                 "CyberWatch reads the bot's name, creates the webhook secret and registers the webhook.",
                 "fields": [Field("bot_token", "telegram_bot_token", "Bot token", secret=True)]},
    "whatsapp": {"label": "WhatsApp Cloud API", "purpose": "Security alerts by WhatsApp (Meta Business account).",
                 "fields": [Field("phone_number_id", "whatsapp_phone_number_id", "Phone number ID"),
                            Field("access_token", "whatsapp_access_token", "Access token", secret=True),
                            Field("app_secret", "whatsapp_app_secret", "App secret (delivery receipts)", secret=True,
                                  required=False),
                            Field("verify_token", "whatsapp_verify_token", "Webhook verify token", secret=True,
                                  required=False)]},
    "smtp": {"label": "Email (SMTP)", "purpose": "All email: alerts, sign-in, invitations, reports.",
             "fields": [Field("host", "smtp_host", "SMTP server"),
                        Field("port", "smtp_port", "Port", kind="int"),
                        Field("username", "smtp_username", "Username", required=False),
                        Field("password", "smtp_password", "Password", secret=True, required=False),
                        Field("from", "email_from", "From address"),
                        Field("starttls", "smtp_starttls", "Use STARTTLS (ports other than 465)", kind="bool",
                              required=False)]},
    "paystack": {"label": "Paystack", "purpose": "Card payments and webhooks.",
                 "fields": [Field("secret_key", "paystack_secret_key", "Secret key", secret=True)]},
}
# Values CyberWatch generates itself (not typed by the admin).
DERIVED = {"telegram": [Field("bot_username", "telegram_bot_username", "Bot username"),
                        Field("webhook_secret", "telegram_webhook_secret", "Webhook secret", secret=True)]}

SECRET_STR_SETTINGS = {"smtp_password", "whatsapp_access_token", "whatsapp_app_secret", "whatsapp_verify_token",
                       "telegram_bot_token", "telegram_webhook_secret", "paystack_secret_key"}


class IntegrationError(Exception):
    def __init__(self, message: str, code: str = "validation_failed", http_status: int | None = None):
        super().__init__(message)
        self.message, self.code, self.http_status = message, code, http_status


def _fields(name: str) -> list[Field]:
    return INTEGRATIONS[name]["fields"] + DERIVED.get(name, [])


def _aad(name: str, field: str) -> bytes:
    return CredentialVault.associated_data("platform", name, f"integration_secret:{field}")


def _enc(name: str, field: str, value: str) -> dict[str, str]:
    blob = get_vault().encrypt(value.encode(), _aad(name, field))
    return {"key_id": blob.key_id, "nonce": base64.b64encode(blob.nonce).decode(),
            "ct": base64.b64encode(blob.ciphertext).decode()}


def _dec(name: str, field: str, enc: dict[str, str]) -> str:
    blob = EncryptedBlob(enc["key_id"], base64.b64decode(enc["nonce"]), base64.b64decode(enc["ct"]))
    return get_vault().decrypt(blob, _aad(name, field)).decode()


def _hint(value: str) -> str:
    return f"…{value[-4:]}" if len(value) >= 8 else "set"


def stored_values(row: PlatformSetting | None, name: str) -> dict[str, Any]:
    """Decrypted values of one stored integration (internal use only; never returned by the API)."""
    out: dict[str, Any] = {}
    if row is None:
        return out
    for f in _fields(name):
        v = (row.value.get("fields") or {}).get(f.name)
        if v is None:
            continue
        out[f.name] = _dec(name, f.name, v) if f.secret and isinstance(v, dict) else v
    return out


# ---------------------------------------------------------------- applying to the running process

_lock = threading.Lock()
_env_originals: dict[str, Any] = {}  # .env value of each setting currently overridden from the platform configuration
_last_refresh = 0.0


def _coerce(f: Field, value: Any) -> Any:
    if f.setting in SECRET_STR_SETTINGS:
        return SecretStr(str(value)) if value not in (None, "") else None
    if f.kind == "int":
        return int(value)
    if f.kind == "bool":
        return bool(value)
    return value


def apply(db: Session) -> dict[str, str]:
    """Overlay platform-configured values on this process's settings. Settings without a platform value are left
    alone; a setting whose platform value was removed gets its .env value back."""
    s = get_settings()
    rows = {r.key[len(PREFIX):]: r for r in db.execute(select(PlatformSetting).where(
        PlatformSetting.key.like(f"{PREFIX}%"))).scalars()}
    applied: dict[str, str] = {}
    with _lock:
        for name in INTEGRATIONS:
            values = stored_values(rows[name], name) if name in rows else {}
            for f in _fields(name):
                if f.name in values:
                    _env_originals.setdefault(f.setting, getattr(s, f.setting))
                    setattr(s, f.setting, _coerce(f, values[f.name]))
                    applied[f.setting] = name
                elif f.setting in _env_originals:
                    setattr(s, f.setting, _env_originals.pop(f.setting))
    return applied


def refresh_if_due(force: bool = False) -> None:
    """Called before requests and tasks: re-read platform values at most every ``REFRESH_SECONDS``."""
    global _last_refresh
    now = time.monotonic()
    if not force and now - _last_refresh < REFRESH_SECONDS:
        return
    _last_refresh = now
    try:
        from app.db.session import platform_session

        with platform_session() as db:
            apply(db)
    except Exception as exc:  # noqa: BLE001 - keep running with the values already loaded
        log.warning("integration_refresh_failed", error=f"{type(exc).__name__}: {str(exc)[:200]}")


def env_original(setting: str) -> Any:
    s = get_settings()
    return _env_originals.get(setting, getattr(s, setting))


# ---------------------------------------------------------------- provider tests


def _http_get(url: str, *, headers: dict | None = None, params: dict | None = None, max_bytes: int = 65536):
    from app.core.http import pinned_request

    return pinned_request("GET", url, allowed_ports=[443], params=params, headers=headers or {}, timeout=20.0,
                          max_body_bytes=max_bytes)


def test_values(name: str, v: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Check the values with the provider. Returns (what was confirmed, derived values); raises IntegrationError."""
    s = get_settings()
    try:
        if name == "wordfence":
            from app.vulnintel.providers import ProviderError, Wordfence

            key = str(v.get("api_key") or "").strip()
            if not key:
                raise IntegrationError("Enter the Wordfence Intelligence API key.")
            try:
                p = Wordfence(key=key).probe()
            except ProviderError as exc:
                raise IntegrationError(exc.message, http_status=exc.http_status) from None
            _pending_handoff[p["feed"]] = p["body"]  # imported by the worker if the key is accepted (save/retest)
            return (f"Connected: Wordfence Intelligence API {p['api_version']} accepted the key and returned valid "
                    f"vulnerability data from the {p['feed']} feed ({p['bytes'] / 1_048_576:.0f} MB, e.g. "
                    f"\"{p['sample']}\"). The vulnerability database is being updated in the background."), {}
        if name == "nvd":
            r = _http_get(s.nvd_api_base, headers={"apiKey": v["api_key"]}, params={"cveId": "CVE-2021-44228"})
            if r.status_code in (401, 403, 404):
                raise IntegrationError(f"NVD rejected the key (HTTP {r.status_code}).")
            if r.status_code != 200:
                raise IntegrationError(f"NVD answered HTTP {r.status_code}.")
            return "NVD accepted the key.", {}
        if name == "telegram":
            resp = httpx.post(f"{s.telegram_api_base.rstrip('/')}/bot{v['bot_token']}/getMe", json={}, timeout=20)
            doc = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
            if resp.status_code != 200 or not doc.get("ok"):
                raise IntegrationError("Telegram rejected the bot token.")
            username = (doc.get("result") or {}).get("username")
            return f"Bot @{username} found.", {"bot_username": username}
        if name == "whatsapp":
            resp = httpx.get(f"{s.whatsapp_api_base}/{s.whatsapp_api_version}/{v['phone_number_id']}",
                             params={"fields": "display_phone_number"},
                             headers={"Authorization": f"Bearer {v['access_token']}"}, timeout=20)
            if resp.status_code != 200:
                raise IntegrationError(f"WhatsApp rejected the phone number ID or token (HTTP {resp.status_code}).")
            return f"WhatsApp number {resp.json().get('display_phone_number', '')} found.".replace("  ", " "), {}
        if name == "smtp":
            port = int(v["port"])
            implicit = port == 465
            cls = smtplib.SMTP_SSL if implicit else smtplib.SMTP
            kwargs: dict[str, Any] = {"context": ssl.create_default_context()} if implicit else {}
            try:
                with cls(v["host"], port, timeout=20, **kwargs) as smtp:
                    if v.get("starttls", True) and not implicit:
                        smtp.starttls(context=ssl.create_default_context())
                    if v.get("username") and v.get("password"):
                        smtp.login(v["username"], v["password"])
            except smtplib.SMTPAuthenticationError as exc:
                raise IntegrationError(f"The SMTP server refused the login ({exc.smtp_code}).") from exc
            except (smtplib.SMTPException, OSError) as exc:
                raise IntegrationError(f"Could not use the SMTP server ({type(exc).__name__}: {str(exc)[:120]}).") from exc
            return f"Connected to {v['host']}:{port}" + (" and signed in." if v.get("username") else "."), {}
        if name == "paystack":
            r = _http_get(f"{s.paystack_base_url.rstrip('/')}/balance",
                          headers={"Authorization": f"Bearer {v['secret_key']}"})
            if r.status_code in (401, 403):
                raise IntegrationError("Paystack rejected the secret key.")
            if r.status_code != 200:
                raise IntegrationError(f"Paystack answered HTTP {r.status_code}.")
            return "Paystack accepted the secret key.", {}
    except IntegrationError:
        raise
    except Exception as exc:  # noqa: BLE001 - network problems are a failed test, never a crash
        raise IntegrationError(f"Could not reach the provider ({type(exc).__name__}).") from exc
    raise IntegrationError("Unknown integration.")


# ---------------------------------------------------------------- save, remove, view


def _row(db: Session, name: str) -> PlatformSetting | None:
    return db.get(PlatformSetting, f"{PREFIX}{name}")


TEST_PREFIX = "integration_test:"  # results of connection tests (no secrets); separate from the encrypted values


def _test_row(db: Session, name: str) -> PlatformSetting:
    row = db.get(PlatformSetting, f"{TEST_PREFIX}{name}")
    if row is None:
        row = PlatformSetting(key=f"{TEST_PREFIX}{name}", value={}, description=f"{INTEGRATIONS[name]['label']} "
                                                                                  "connection tests")
        db.add(row)
    return row


def record_test(db: Session, name: str, ok: bool, message: str, http_status: int | None = None,
                replacement: bool = False, user_id=None) -> None:
    """Remember a connection test. ``replacement``: a new value that was rejected while saving; the configuration
    in use is unchanged, so the connection status still comes from its own last test."""
    row = _test_row(db, name)
    entry = {"at": utcnow().isoformat(), "ok": ok, "message": message[:1000], "http_status": http_status}
    value = dict(row.value or {})
    if replacement:
        value["last_rejected"] = entry
    else:
        value["last_test"] = entry
        if ok:
            value.pop("last_rejected", None)
    row.value, row.updated_by, row.updated_at = value, user_id, utcnow()
    db.flush()


def effective_values(db: Session, name: str) -> dict[str, Any]:
    """The values in use (saved here, else the server .env), for a retest. Internal use only."""
    current = stored_values(_row(db, name), name)
    out: dict[str, Any] = {}
    for f in INTEGRATIONS[name]["fields"]:
        v = current.get(f.name)
        if v in (None, ""):
            v = env_original(f.setting)
            if isinstance(v, SecretStr):
                v = v.get_secret_value()
        if v not in (None, ""):
            out[f.name] = v
    return out


def retest(db: Session, name: str, user_id=None) -> str:
    """Test the configuration in use again, without changing it. Raises IntegrationError (already recorded)."""
    if name not in INTEGRATIONS:
        raise IntegrationError("Unknown integration.", "not_found")
    values = effective_values(db, name)
    missing = [f.label for f in INTEGRATIONS[name]["fields"] if f.required and f.name not in values]
    if missing:
        raise IntegrationError(f"Not configured: {', '.join(missing)} not set.", "not_configured")
    try:
        confirmed, _ = test_values(name, values)
    except IntegrationError as exc:
        record_test(db, name, False, exc.message, exc.http_status, user_id=user_id)
        raise
    record_test(db, name, True, confirmed, 200 if name == "wordfence" else None, user_id=user_id)
    row = _row(db, name)
    if row is not None:
        row.value = {**row.value, "verified_at": utcnow().isoformat(), "verified": confirmed}
    if name == "wordfence":
        _queue_wordfence_sync()
    return confirmed


_pending_handoff: dict[str, bytes | None] = {}  # feed downloaded by the last successful key test in this process


def _queue_wordfence_sync() -> None:
    from app.vulnintel import service as vuln

    for feed, body in list(_pending_handoff.items()):
        _pending_handoff.pop(feed, None)
        if body:
            vuln.save_handoff(feed, body)
    try:
        vuln.dispatch_wordfence_sync(0)
    except Exception as exc:  # noqa: BLE001 - the daily sync catches up; the key itself is fine
        log.warning("wordfence_sync_not_queued", error=type(exc).__name__)


def save(db: Session, name: str, submitted: dict[str, Any], user_id) -> dict[str, Any]:
    """Merge with stored values (blank secret = keep), test with the provider, store encrypted, apply."""
    if name not in INTEGRATIONS:
        raise IntegrationError("Unknown integration.", "not_found")
    row = _row(db, name)
    current = stored_values(row, name)
    values: dict[str, Any] = {}
    for f in INTEGRATIONS[name]["fields"]:
        raw = submitted.get(f.name)
        if isinstance(raw, str):
            raw = raw.strip()
        if raw in (None, "") and f.kind != "bool":
            raw = current.get(f.name)
            if raw in (None, "") and f.kind == "int":
                raw = env_original(f.setting)
        if f.kind == "int" and raw not in (None, ""):
            try:
                raw = int(raw)
            except (TypeError, ValueError):
                raise IntegrationError(f"{f.label} must be a number.")
        if f.kind == "bool":
            raw = bool(raw) if raw is not None else bool(current.get(f.name, True))
        if f.required and raw in (None, ""):
            raise IntegrationError(f"{f.label} is required.")
        if isinstance(raw, str) and len(raw) > 2000:
            raise IntegrationError(f"{f.label} is too long.")
        if raw not in (None, ""):
            values[f.name] = raw
    confirmed, derived = test_values(name, values)
    if name == "telegram":
        derived["webhook_secret"] = current.get("webhook_secret") or secrets.token_urlsafe(32)
    values |= {k: v for k, v in derived.items() if v}
    fields_out: dict[str, Any] = {}
    hints: dict[str, str] = {}
    for f in _fields(name):
        if f.name not in values:
            continue
        if f.secret:
            fields_out[f.name] = _enc(name, f.name, str(values[f.name]))
            hints[f.name] = _hint(str(values[f.name]))
        else:
            fields_out[f.name] = values[f.name]
    doc = {"fields": fields_out, "hints": hints, "verified_at": utcnow().isoformat(), "verified": confirmed}
    if row is None:
        row = PlatformSetting(key=f"{PREFIX}{name}", value=doc, description=f"{INTEGRATIONS[name]['label']} (encrypted)")
        db.add(row)
    row.value, row.updated_by, row.updated_at = doc, user_id, utcnow()
    db.flush()
    apply(db)
    record_test(db, name, True, confirmed, 200 if name == "wordfence" else None, user_id=user_id)
    if name == "wordfence":
        _queue_wordfence_sync()
    if name == "telegram":
        from app.services import telegram

        try:
            telegram.setup_webhook()
            confirmed += " Webhook registered."
        except Exception as exc:  # noqa: BLE001 - saved; the webhook can be registered again from the CLI
            confirmed += f" The webhook could not be registered yet ({str(exc)[:120]}); run app.cli telegram-setup."
        row.value = {**row.value, "verified": confirmed}
    return {"confirmed": confirmed, "fields_changed": sorted(k for k in submitted if submitted.get(k) not in (None, ""))}


def remove(db: Session, name: str) -> None:
    row = _row(db, name)
    if row is not None:
        db.delete(row)
        db.flush()
    tests = db.get(PlatformSetting, f"{TEST_PREFIX}{name}")
    if tests is not None:  # earlier tests were of the removed values
        db.delete(tests)
        db.flush()
    apply(db)


def overview(db: Session) -> list[dict[str, Any]]:
    from app.models import User

    out = []
    for name, spec in INTEGRATIONS.items():
        row = _row(db, name)
        stored = (row.value if row else {}) or {}
        by = db.get(User, row.updated_by) if row and row.updated_by else None
        fields = []
        env_required: list[bool] = []
        for f in spec["fields"]:
            env_val = env_original(f.setting)
            env_has = env_val not in (None, "") and f.kind != "bool"
            if f.required:
                env_required.append(env_has)
            item: dict[str, Any] = {"name": f.name, "label": f.label, "secret": f.secret, "required": f.required,
                                    "kind": f.kind, "set_here": f.name in (stored.get("fields") or {})}
            if f.secret:
                item["hint"] = (stored.get("hints") or {}).get(f.name)
                item["set_in_env"] = env_has
            else:
                item["value"] = (stored.get("fields") or {}).get(f.name, env_val if not f.secret else None)
                if isinstance(item["value"], SecretStr):
                    item["value"] = None
            fields.append(item)
        derived = {}
        if name == "telegram" and row:
            derived["bot"] = (stored.get("fields") or {}).get("bot_username")
        if name == "wordfence":
            derived["intel"] = _wordfence_intel(db)
        env_set = bool(env_required) and all(env_required)
        source = "platform" if row else ("env" if env_set else "not_set")
        tests = (db.get(PlatformSetting, f"{TEST_PREFIX}{name}") or PlatformSetting(value={})).value or {}
        last = tests.get("last_test")
        status = "not_set" if source == "not_set" else (
            "untested" if not last else "connected" if last.get("ok") else "failed")
        out.append({"name": name, "label": spec["label"], "purpose": spec["purpose"],
                    "source": source, "status": status, "last_test": last,
                    "last_rejected": tests.get("last_rejected"),
                    "verified": stored.get("verified"), "verified_at": stored.get("verified_at"),
                    "updated_by": (by.full_name or by.email) if by else None,
                    "updated_at": row.updated_at if row else None, "fields": fields, **derived})
    return out


def _wordfence_intel(db: Session) -> dict[str, Any]:
    """Sync status of the Wordfence feed for the card (no secrets)."""
    from sqlalchemy import func

    from app.models import IntelProviderStatus, VulnerabilityRecord
    from app.vulnintel.providers import WF_API_VERSION, Wordfence, next_request_at

    row = db.get(IntelProviderStatus, "wordfence")
    key = get_settings().wordfence_api_key
    try:
        next_allowed = next_request_at(key) if key else None
    except Exception:  # noqa: BLE001 - informational only
        next_allowed = None
    wf = Wordfence(key="")
    meta = dict(row.meta or {}) if row else {}
    return {"api_version": WF_API_VERSION, "feed": meta.get("feed") or wf.feed, "endpoint": meta.get("endpoint")
            or wf.url(), "state": row.state if row else "never_run", "detail": row.detail if row else None,
            "records": db.execute(select(func.count()).select_from(VulnerabilityRecord).where(
                VulnerabilityRecord.source == "wordfence")).scalar_one(),
            "vulnerabilities": meta.get("vulnerabilities"),
            "last_sync_at": row.last_success_at if row else None,
            "last_attempt_at": row.last_attempt_at if row else None,
            "last_failure_at": row.last_failure_at if row else None,
            "last_error": row.last_error if row else None, "http_status": meta.get("http_status"),
            "note": meta.get("note"), "next_retry_at": meta.get("next_retry_at"),
            "next_request_allowed_at": next_allowed.isoformat() if next_allowed else None}


def rotate(db: Session) -> int:
    """Re-encrypt stored secrets with the primary vault key (app.cli rotate-credentials)."""
    n = 0
    for row in db.execute(select(PlatformSetting).where(PlatformSetting.key.like(f"{PREFIX}%"))).scalars():
        name = row.key[len(PREFIX):]
        if name not in INTEGRATIONS:
            continue
        fields = dict(row.value.get("fields") or {})
        for f in _fields(name):
            v = fields.get(f.name)
            if f.secret and isinstance(v, dict):
                blob = EncryptedBlob(v["key_id"], base64.b64decode(v["nonce"]), base64.b64decode(v["ct"]))
                if get_vault().needs_rotation(blob):
                    fields[f.name] = _enc(name, f.name, _dec(name, f.name, v))
                    n += 1
        row.value = {**row.value, "fields": fields}
    return n
