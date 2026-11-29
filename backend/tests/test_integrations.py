"""Integration keys managed in Admin > Configuration: tested with the provider before they are accepted, stored
encrypted (never hashed: they must be sent to the provider), never shown back, applied to running processes, taking
precedence over .env and falling back to it when removed."""

from __future__ import annotations

import json
import socket

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from app.core.config import get_settings
from app.core.http import set_transport_factory
from app.db.session import platform_session
from app.models import AuditEvent, PlatformSetting
from app.services import integrations
from tests.test_security import _staff
from tests.test_vulnintel import HELLO_VULN, OLD_CORE_VULN, wordfence_response

GOOD_WF = "wf-good-key-0123456789abcd"


@pytest.fixture(autouse=True)
def _clean_overrides():
    yield
    with platform_session() as db:
        for row in db.execute(select(PlatformSetting).where(PlatformSetting.key.like("integration%:%"))).scalars():
            db.delete(row)
        db.flush()
        integrations.apply(db)  # restore the .env values in this process
        db.commit()


@pytest.fixture
def admin():
    return _staff("config-admin@trustdata.example.com", ["platform_admin"])


@pytest.fixture
def providers(monkeypatch):
    real = socket.getaddrinfo
    hosts = ("www.wordfence.com", "services.nvd.nist.gov", "api.paystack.co")

    def resolve(host, port, *a, **k):
        if host in hosts:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.143.164.251", port))]
        return real(host, port, *a, **k)

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.headers["host"]
        if host == "www.wordfence.com":
            return wordfence_response(request, {v["id"]: v for v in (HELLO_VULN, OLD_CORE_VULN)}, key=GOOD_WF)
        return httpx.Response(404)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    set_transport_factory(lambda: httpx.MockTransport(handler))
    yield
    set_transport_factory(None)


def test_wordfence_key_tested_encrypted_hidden_and_applied(admin, providers, monkeypatch):
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "env-key")
    r = admin.put("/api/v1/admin/integrations/wordfence", json={"values": {"api_key": "wrong-key-000000"}})
    assert r.status_code == 422 and "Authentication failed (HTTP 401)" in r.json()["error"]["message"]
    with platform_session() as db:
        assert db.get(PlatformSetting, "integration:wordfence") is None, "a rejected key is never stored"
    assert get_settings().wordfence_api_key == "env-key"

    r = admin.put("/api/v1/admin/integrations/wordfence", json={"values": {"api_key": GOOD_WF}})
    assert r.status_code == 200, r.text
    assert "accepted" in r.json()["confirmed"]
    assert get_settings().wordfence_api_key == GOOD_WF, "applied to the running process at once"
    listing = admin.get("/api/v1/admin/integrations")
    assert GOOD_WF not in listing.text, "never shown back"
    wf = next(i for i in listing.json()["items"] if i["name"] == "wordfence")
    assert wf["source"] == "platform" and wf["fields"][0]["hint"] == "…abcd" and wf["updated_by"]
    with platform_session() as db:
        row = db.get(PlatformSetting, "integration:wordfence")
        assert GOOD_WF not in json.dumps(row.value) and "ct" in row.value["fields"]["api_key"], "stored encrypted"
        actions = [a.action for a in db.execute(select(AuditEvent)).scalars()]
        assert {"admin.integration_rejected", "admin.integration_updated"} <= set(actions)
        assert GOOD_WF not in json.dumps([a.details for a in db.execute(select(AuditEvent)).scalars()], default=str)

    # Another process picks it up from the database.
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "stale")
    integrations._env_originals.pop("wordfence_api_key", None)
    integrations.refresh_if_due(force=True)
    assert get_settings().wordfence_api_key == GOOD_WF

    r = admin.delete("/api/v1/admin/integrations/wordfence")
    assert r.status_code == 200 and get_settings().wordfence_api_key == "stale", "back to the .env value"
    assert r.json()["item"]["source"] == "env"


def test_smtp_blank_password_keeps_the_saved_one(admin, monkeypatch):
    logins = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None, **kw):
            self.host = host

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            logins.append((self.host, user, password))

    monkeypatch.setattr(integrations.smtplib, "SMTP", FakeSMTP)
    base = "/api/v1/admin/integrations/smtp"
    r = admin.put(base, json={"values": {"host": "smtppro.zoho.com", "port": 587, "username": "hello@trustdata.ng",
                                         "password": "mail-pass-1234", "from": "CyberWatch <hello@trustdata.ng>",
                                         "starttls": True}})
    assert r.status_code == 200, r.text
    r = admin.put(base, json={"values": {"host": "smtp.zoho.eu", "port": 587, "username": "hello@trustdata.ng",
                                         "password": "", "from": "CyberWatch <hello@trustdata.ng>", "starttls": True}})
    assert r.status_code == 200, r.text
    assert logins[-1] == ("smtp.zoho.eu", "hello@trustdata.ng", "mail-pass-1234")
    s = get_settings()
    assert s.smtp_host == "smtp.zoho.eu" and s.smtp_password.get_secret_value() == "mail-pass-1234"
    assert s.email_from == "CyberWatch <hello@trustdata.ng>"
    assert admin.put(base, json={"values": {"host": "", "port": 587, "from": "x"}}).status_code == 200, \
        "blank host keeps the saved host too"
    assert admin.put(base, json={"values": {"port": "abc"}}).status_code == 422


def test_telegram_token_only_derives_bot_and_webhook(admin, client, monkeypatch):
    calls = []

    def fake_post(url, json=None, timeout=None, **kw):  # noqa: A002
        calls.append((url.rsplit("/", 1)[1], json))
        if "/botBAD/" in url:
            return httpx.Response(401, json={"ok": False, "description": "Unauthorized"})
        return httpx.Response(200, json={"ok": True, "result": {"username": "TrustDataAlertsBot"}})

    from app.services import telegram

    monkeypatch.setattr(integrations.httpx, "post", fake_post)
    monkeypatch.setattr(telegram.httpx, "post", fake_post)
    assert admin.put("/api/v1/admin/integrations/telegram", json={"values": {"bot_token": "BAD"}}).status_code == 422
    r = admin.put("/api/v1/admin/integrations/telegram", json={"values": {"bot_token": "123456:real-token-abcd"}})
    assert r.status_code == 200, r.text
    assert "Bot @TrustDataAlertsBot found" in r.json()["confirmed"] and "Webhook registered" in r.json()["confirmed"]
    s = get_settings()
    assert s.telegram_bot_username == "TrustDataAlertsBot" and s.telegram_webhook_secret is not None
    hook = next(c for c in calls if c[0] == "setWebhook")[1]
    assert hook["secret_token"] == s.telegram_webhook_secret.get_secret_value()
    assert hook["url"].endswith("/api/v1/webhooks/telegram")
    assert r.json()["item"]["bot"] == "TrustDataAlertsBot"
    # The generated secret is what the webhook now accepts.
    ok = client.post("/api/v1/webhooks/telegram", content=b"{}",
                     headers={"X-Telegram-Bot-Api-Secret-Token": s.telegram_webhook_secret.get_secret_value()})
    assert ok.status_code == 200


def test_only_platform_admins(alice, monkeypatch):
    noc = _staff("noc-config@trustdata.example.com", ["noc_monitor"])
    assert noc.get("/api/v1/admin/integrations").status_code == 403
    assert noc.put("/api/v1/admin/integrations/wordfence", json={"values": {"api_key": "x"}}).status_code == 403
    sess, _ = alice
    assert sess.get("/api/v1/admin/integrations").status_code in (401, 403, 404)


def test_rotation_reencrypts_stored_keys(admin, providers):
    assert admin.put("/api/v1/admin/integrations/wordfence", json={"values": {"api_key": GOOD_WF}}).status_code == 200
    with platform_session() as db:
        assert integrations.rotate(db) == 0, "already under the primary key"
        row = db.get(PlatformSetting, "integration:wordfence")
        assert integrations.stored_values(row, "wordfence")["api_key"] == GOOD_WF


def test_secret_settings_keep_their_types():
    f = integrations.INTEGRATIONS["smtp"]["fields"]
    port = next(x for x in f if x.name == "port")
    assert integrations._coerce(port, "465") == 465
    pw = next(x for x in f if x.name == "password")
    assert isinstance(integrations._coerce(pw, "x"), SecretStr)
