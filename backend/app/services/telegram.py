"""Telegram alerts through a bot (Telegram Bot API).

Setup (owner, once): create a bot with @BotFather, put ``CW_TELEGRAM_BOT_TOKEN``, ``CW_TELEGRAM_BOT_USERNAME`` and a
random ``CW_TELEGRAM_WEBHOOK_SECRET`` in the server's .env, then run ``python -m app.cli telegram-setup`` (registers
the webhook ``<public URL>/api/v1/webhooks/telegram`` with the secret).

Linking (each person, from Settings): CyberWatch creates a one-time code valid for 15 minutes and a link
``https://t.me/<bot>?start=<code>``. Opening it and pressing Start sends ``/start <code>`` to the bot; the webhook
matches the code (stored only as a hash) and saves that person's chat id. ``/stop`` in the chat, or Disconnect in
Settings, removes it. Telegram cannot message anyone who has not started the bot, so nobody can be added without
their own action.

The webhook only accepts requests carrying the secret token Telegram sends in ``X-Telegram-Bot-Api-Secret-Token``;
message content is untrusted and only ``/start <code>``, ``/stop`` and ``/help`` are understood.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.base import utcnow
from app.models import User

log = get_logger("telegram")

LINK_TTL = timedelta(minutes=15)
_START = re.compile(r"^/start(?:@\w+)?\s+([A-Za-z0-9_-]{16,64})\s*$")
MAX_TEXT = 4000  # Telegram's limit is 4096 characters


class TelegramUnconfigured(Exception):
    pass


class TelegramError(Exception):
    def __init__(self, message: str, permanent: bool = False):
        super().__init__(message)
        self.permanent = permanent


def configured() -> bool:
    s = get_settings()
    return bool(s.telegram_bot_token and s.telegram_bot_username)


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _call(method: str, payload: dict[str, Any]) -> dict[str, Any]:
    s = get_settings()
    if not s.telegram_bot_token:
        raise TelegramUnconfigured("Telegram is not configured (CW_TELEGRAM_BOT_TOKEN).")
    url = f"{s.telegram_api_base.rstrip('/')}/bot{s.telegram_bot_token.get_secret_value()}/{method}"
    try:
        resp = httpx.post(url, json=payload, timeout=20)
    except httpx.HTTPError as exc:
        raise TelegramError(f"Telegram API unreachable ({type(exc).__name__}).") from exc
    try:
        doc = resp.json()
    except ValueError:
        doc = {}
    if resp.status_code == 429:
        raise TelegramError("Telegram rate limit reached.")
    if resp.status_code >= 500:
        raise TelegramError(f"Telegram API error HTTP {resp.status_code}.")
    if resp.status_code >= 400 or not doc.get("ok"):
        desc = str(doc.get("description", f"HTTP {resp.status_code}"))[:200]
        # 403: the person blocked the bot or deleted the chat; 400 chat not found: never started it.
        raise TelegramError(f"Telegram refused the message ({desc}).", permanent=resp.status_code in (400, 403))
    return doc.get("result") or {}


def send_message(chat_id: str, text: str) -> str:
    result = _call("sendMessage", {"chat_id": chat_id, "text": text[:MAX_TEXT], "disable_web_page_preview": True})
    return str(result.get("message_id", ""))


# ---------------------------------------------------------------- linking


def start_link(db: Session, user: User) -> dict[str, Any]:
    if not configured():
        raise TelegramUnconfigured("Telegram alerts are not available on this platform yet.")
    code = secrets.token_urlsafe(24)
    prefs = dict(user.preferences or {})
    prefs["telegram_link"] = {"code_hash": _hash(code), "expires_at": (utcnow() + LINK_TTL).isoformat()}
    user.preferences = prefs
    username = get_settings().telegram_bot_username.lstrip("@")
    return {"url": f"https://t.me/{username}?start={code}", "bot": f"@{username}",
            "expires_in_minutes": int(LINK_TTL.total_seconds() // 60)}


def unlink(user: User) -> None:
    prefs = dict(user.preferences or {})
    for k in ("telegram_chat_id", "telegram_linked_at", "telegram_link"):
        prefs.pop(k, None)
    user.preferences = prefs


def public_preferences(prefs: dict[str, Any] | None) -> dict[str, Any]:
    """Preferences as shown to the person: no link code hash, no chat id."""
    out = {k: v for k, v in (prefs or {}).items() if k not in ("telegram_link", "telegram_chat_id")}
    out["telegram_connected"] = bool((prefs or {}).get("telegram_chat_id"))
    return out


def chat_id_of(user: User) -> str | None:
    v = (user.preferences or {}).get("telegram_chat_id")
    return str(v) if v else None


# ---------------------------------------------------------------- webhook


def verify_secret(header: str | None) -> bool:
    secret = get_settings().telegram_webhook_secret
    return bool(secret and header and hmac.compare_digest(header, secret.get_secret_value()))


def process_update(db: Session, raw: bytes) -> dict[str, Any]:
    """Handle one update from Telegram. Returns what was done (for the response and tests)."""
    try:
        update = json.loads(raw)
    except ValueError:
        return {"action": "ignored", "reason": "invalid json"}
    msg = update.get("message") if isinstance(update, dict) else None
    if not isinstance(msg, dict):
        return {"action": "ignored"}
    chat = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
    chat_id = chat.get("id")
    text = msg.get("text") if isinstance(msg.get("text"), str) else ""
    if not isinstance(chat_id, int) or chat.get("type") != "private":
        return {"action": "ignored", "reason": "only private chats"}
    m = _START.match(text.strip())
    if m:
        user = db.execute(select(User).where(
            User.preferences["telegram_link"]["code_hash"].astext == _hash(m.group(1)))).scalar_one_or_none()
        link = (user.preferences or {}).get("telegram_link") if user else None
        if user is None or not link or link.get("expires_at", "") < utcnow().isoformat() or not user.is_active:
            _reply(chat_id, "This link has expired or was already used. Create a new one in CyberWatch: Settings > "
                            "Profile > Telegram.")
            return {"action": "rejected", "reason": "unknown or expired code"}
        prefs = dict(user.preferences)
        prefs.pop("telegram_link", None)
        prefs["telegram_chat_id"], prefs["telegram_linked_at"] = str(chat_id), utcnow().isoformat()
        user.preferences = prefs
        from app.services import audit

        audit.record(db, "user.telegram_linked", target_type="user", target_id=user.id)
        db.commit()
        _reply(chat_id, "Connected. You will receive CyberWatch security alerts here for the alert policies that "
                        "include Telegram. Send /stop to disconnect.")
        return {"action": "linked", "user_id": str(user.id)}
    if text.strip().startswith("/stop"):
        users = db.execute(select(User).where(
            User.preferences["telegram_chat_id"].astext == str(chat_id))).scalars().all()
        for u in users:
            unlink(u)
        db.commit()
        _reply(chat_id, "Disconnected. You will not receive CyberWatch alerts here any more.")
        return {"action": "unlinked", "users": len(users)}
    _reply(chat_id, "This is the CyberWatch alert bot. Connect it from CyberWatch: Settings > Profile > Telegram.")
    return {"action": "help"}


def _reply(chat_id: int, text: str) -> None:
    try:
        send_message(str(chat_id), text)
    except (TelegramError, TelegramUnconfigured) as exc:
        log.warning("telegram_reply_failed", error=str(exc))


def setup_webhook() -> dict[str, Any]:
    s = get_settings()
    if not s.telegram_webhook_secret:
        raise TelegramUnconfigured("Set CW_TELEGRAM_WEBHOOK_SECRET (a long random string) first.")
    me = _call("getMe", {})
    url = f"{s.public_base_url.rstrip('/')}/api/v1/webhooks/telegram"
    _call("setWebhook", {"url": url, "secret_token": s.telegram_webhook_secret.get_secret_value(),
                         "allowed_updates": ["message"], "drop_pending_updates": True})
    return {"bot": me.get("username"), "webhook": url}
