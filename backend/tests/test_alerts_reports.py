"""Phase 8: alerts carry the structured explanation (email, Telegram), Telegram linking and delivery, score-drop and
remediation-result alerts, and the security posture report with score and trends."""

from __future__ import annotations

import json
import re
import uuid
from datetime import date, timedelta

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import platform_session, tenant_session
from app.models import Notification, SecurityScore, User, Website
from app.services import notifications as ns
from app.services.email_templates import render_html

SECRET = "telegram-webhook-secret-0123456789"


def _site(tid, name="Shop"):
    with tenant_session(tid) as db:
        w = Website(tenant_id=tid, name=name, url=f"https://{name.lower()}.example.com/", hostname=f"{name.lower()}.example.com")
        db.add(w)
        db.commit()
        return w.id


def _incident(tid, wid, severity="critical", source="clamav"):
    from app.services.incidents import DetectionSpec, raise_detection

    with tenant_session(tid) as db:
        inc, _ = raise_detection(db, DetectionSpec(
            tenant_id=tid, website_id=wid, title="Malware detected (Php.Webshell): wp-content/uploads/x.php",
            summary="A web shell.", category="malware", finding_class="confirmed_malware", severity=severity,
            confidence="high", detection_source=source, rule_key="clamav:Php.Webshell", dedupe_key=f"t:{uuid.uuid4()}",
            recommended_action="Quarantine it.", requires_human_verification=False,
            affected_resources=[{"type": "file", "path": "wp-content/uploads/x.php"}]))
        db.commit()
        return inc.id


@pytest.fixture
def tg(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "telegram_bot_token", SecretStr("123:abc"))
    monkeypatch.setattr(s, "telegram_bot_username", "CyberWatchAlertsBot")
    monkeypatch.setattr(s, "telegram_webhook_secret", SecretStr(SECRET))
    sent: list[dict] = []
    state = {"status": 200}

    def fake_post(url, json=None, timeout=None, **kw):  # noqa: A002
        assert "/bot123:abc/" in url
        sent.append({"method": url.rsplit("/", 1)[1], **(json or {})})
        if state["status"] != 200:
            return httpx.Response(state["status"], json={"ok": False, "description": "Forbidden: bot was blocked"})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": len(sent), "username": "CyberWatchAlertsBot"}})

    from app.services import telegram

    monkeypatch.setattr(telegram.httpx, "post", fake_post)
    return {"sent": sent, "state": state}


def _hook(client, update, secret=SECRET):
    return client.post("/api/v1/webhooks/telegram", content=json.dumps(update),
                       headers={"X-Telegram-Bot-Api-Secret-Token": secret} if secret else {})


def _msg(text, chat_id=555001, chat_type="private"):
    return {"update_id": 1, "message": {"message_id": 1, "chat": {"id": chat_id, "type": chat_type}, "text": text}}


# ---------------------------------------------------------------- explanations in alerts


def test_incident_alerts_carry_the_explanation(alice):
    s, tid = alice
    wid = _site(tid)
    s.post(f"/api/v1/tenants/{tid}/alert-policies", json={"name": "all", "min_severity": "low",
                                                          "recipients": [{"role_key": "owner"}]})
    _incident(tid, wid)
    with platform_session() as db:
        n = db.execute(select(Notification).where(Notification.channel == "email",
                                                  Notification.incident_id.is_not(None))).scalars().first()
    assert "Why it matters:" in n.body and "What to do:" in n.body
    assert "Can CyberWatch fix it? Yes." in n.body and "How the fix is confirmed:" in n.body
    assert n.params["can_fix"] == "yes" and n.params["fix_steps"]
    html = render_html(n.subject, n.body, n.template, n.params, n.category)
    assert "WHY IT MATTERS" in html and "CyberWatch can fix this for you" in html and "How the fix is" in html


# ---------------------------------------------------------------- Telegram


def test_telegram_link_alert_fallback_and_stop(alice, client, tg, monkeypatch):
    s, tid = alice
    r = s.post("/api/v1/auth/me/telegram")
    assert r.status_code == 200, r.text
    url = r.json()["url"]
    code = re.search(r"start=([\w-]+)$", url).group(1)
    assert url.startswith("https://t.me/CyberWatchAlertsBot?start=")
    me = s.get("/api/v1/auth/me").json()["preferences"]
    assert me["telegram_connected"] is False and "telegram_link" not in me, "the code hash never reaches the browser"

    assert _hook(client, _msg(f"/start {code}"), secret=None).status_code == 403
    assert _hook(client, _msg(f"/start {code}"), secret="wrong").status_code == 403
    assert _hook(client, _msg(f"/start {code}", chat_type="group")).json()["action"] == "ignored"
    r = _hook(client, _msg(f"/start {code}"))
    assert r.json()["action"] == "linked" and tg["sent"][-1]["text"].startswith("Connected")
    assert _hook(client, _msg(f"/start {code}", chat_id=999)).json()["action"] == "rejected", "single use"
    me = s.get("/api/v1/auth/me").json()["preferences"]
    assert me["telegram_connected"] is True and "telegram_chat_id" not in me

    # An alert policy with Telegram sends the explained alert to the linked chat.
    wid = _site(tid)
    r = s.post(f"/api/v1/tenants/{tid}/alert-policies", json={
        "name": "tg", "min_severity": "low", "channels": ["telegram"], "email_fallback": True,
        "recipients": [{"role_key": "owner"}]})
    assert r.status_code == 201, r.text
    _incident(tid, wid)
    monkeypatch.setattr(ns, "send_email", lambda *a, **k: "<m@id>")
    with platform_session() as db:
        n = db.execute(select(Notification).where(Notification.channel == "telegram")).scalar_one()
        assert n.recipient == "555001"
        ns.dispatch_due(db)
        db.refresh(n)
        assert n.status == "sent"
    text = tg["sent"][-1]["text"]
    assert "CRITICAL" in text and "Why it matters:" in text and "Can CyberWatch fix it? Yes" in text
    assert "/incidents/" in text and tg["sent"][-1]["chat_id"] == "555001"

    # The person blocks the bot: permanent failure, email fallback.
    tg["state"]["status"] = 403
    _incident(tid, wid)
    with platform_session() as db:
        ns.dispatch_due(db)
        failed = db.execute(select(Notification).where(Notification.channel == "telegram",
                                                       Notification.status == "failed")).scalar_one()
        assert "blocked" in failed.last_error
        ns.dispatch_due(db)
        fb = db.execute(select(Notification).where(Notification.idempotency_key == f"fallback:{failed.id}:alice@alpha.example.com")).scalar_one()
        assert fb.channel == "email" and fb.status == "sent"
    tg["state"]["status"] = 200

    # A test message goes only to the person's own connected chat.
    r = s.post(f"/api/v1/tenants/{tid}/notifications/test", json={"channel": "telegram"})
    assert r.status_code == 202, r.text
    with platform_session() as db:
        t = db.execute(select(Notification).where(Notification.category == "test")).scalar_one()
        assert (t.channel, t.recipient) == ("telegram", "555001")

    # /stop disconnects.
    assert _hook(client, _msg("/stop")).json() == {"status": "ok", "action": "unlinked"}
    assert s.get("/api/v1/auth/me").json()["preferences"]["telegram_connected"] is False
    assert s.post(f"/api/v1/tenants/{tid}/notifications/test", json={"channel": "telegram"}).status_code == 422


def test_expired_link_and_unconfigured_bot(alice, client, tg, monkeypatch):
    s, tid = alice
    code = re.search(r"start=([\w-]+)$", s.post("/api/v1/auth/me/telegram").json()["url"]).group(1)
    with platform_session() as db:
        u = db.execute(select(User).where(User.email == "alice@alpha.example.com")).scalar_one()
        prefs = dict(u.preferences)
        prefs["telegram_link"] = {**prefs["telegram_link"], "expires_at": "2000-01-01T00:00:00+00:00"}
        u.preferences = prefs
        db.commit()
    assert _hook(client, _msg(f"/start {code}")).json()["action"] == "rejected"
    monkeypatch.setattr(get_settings(), "telegram_bot_token", None)
    r = s.post("/api/v1/auth/me/telegram")
    assert r.status_code == 422 and r.json()["error"]["code"] == "unconfigured"
    status = s.get(f"/api/v1/tenants/{tid}/notification-channels").json()
    assert status["telegram"]["configured"] is False


# ---------------------------------------------------------------- score drop and remediation result alerts


def test_score_drop_alert_once_per_day(alice):
    from app.security import posture

    s, tid = alice
    wid = _site(tid)
    s.post(f"/api/v1/tenants/{tid}/alert-policies", json={"name": "events", "min_severity": "critical",
                                                          "recipients": [{"role_key": "owner"}]})
    s.post(f"/api/v1/tenants/{tid}/alert-policies", json={"name": "no events", "min_severity": "critical",
                                                          "event_types": [], "recipients": [{"email": "x@alpha.example.com"}]})
    with platform_session() as db:
        w = db.get(Website, wid)
        w.last_availability_at, w.last_availability_status = w.created_at, "down"   # -10
        w.last_tls_status = "expired"                                                # -15
        db.add(SecurityScore(tenant_id=tid, website_id=wid, day=date.today() - timedelta(days=1), score=100,
                             grade="A", components=[], cleaned_status="clean", secured_status="not_verified"))
        db.commit()
        posture.record(db, w)
        posture.record(db, w)  # again the same day: no second alert
        db.commit()
        rows = db.execute(select(Notification).where(Notification.category == "score_drop")).scalars().all()
    assert len(rows) == 1 and rows[0].recipient == "alice@alpha.example.com"
    assert "fell from 100 (A)" in rows[0].body and "to 75 (C)" in rows[0].body
    assert "Fix the website's security certificate" in rows[0].body and "/profile" in rows[0].body


def test_events_follow_policy_filters(alice):
    s, tid = alice
    w1, w2 = _site(tid, "One"), _site(tid, "Two")
    s.post(f"/api/v1/tenants/{tid}/alert-policies", json={"name": "only one", "website_ids": [str(w1)],
                                                          "event_types": ["remediation_result"],
                                                          "recipients": [{"role_key": "owner"}]})
    assert s.post(f"/api/v1/tenants/{tid}/alert-policies", json={"name": "bad", "event_types": ["nope"],
                                                                 "recipients": [{"role_key": "owner"}]}).status_code == 422
    with platform_session() as db:
        for wid in (w1, w2):
            ns.route_event(db, tenant_id=tid, website=db.get(Website, wid), event_type="remediation_result",
                           severity="high", subject="Clean-up result", body="Problems remain.", key=f"k:{wid}")
        ns.route_event(db, tenant_id=tid, website=db.get(Website, w1), event_type="score_drop", severity="high",
                       subject="Score", body="x", key="s")
        db.commit()
        rows = db.execute(select(Notification).where(Notification.template == "event")).scalars().all()
    assert [(r.category, r.subject) for r in rows] == [("remediation_result", "Clean-up result")]


# ---------------------------------------------------------------- reports


def test_security_posture_report(alice):
    s, tid = alice
    wid = _site(tid)
    _incident(tid, wid)
    with platform_session() as db:
        w = db.get(Website, wid)
        w.last_availability_at, w.last_availability_status = w.created_at, "up"  # checked, so it has a score
        db.add(SecurityScore(tenant_id=tid, website_id=wid, day=date.today() - timedelta(days=5), score=100, grade="A",
                             components=[], cleaned_status="clean", secured_status="not_verified"))
        db.commit()
    assert "security_posture" in s.get(f"/api/v1/tenants/{tid}/report-types").json()
    for fmt in ("csv", "pdf"):
        r = s.post(f"/api/v1/tenants/{tid}/reports", json={"report_type": "security_posture", "format": fmt})
        assert r.status_code in (200, 201), r.text
        assert r.json()["status"] == "ready", r.json()
        body = s.get(f"/api/v1/tenants/{tid}/reports/{r.json()['id']}/download").content
        if fmt == "csv":
            text = body.decode()
            assert "# Overview: Average security score:" in text and "since the start of the period (100)" in text
            assert "# Clean-up and remediation: Incidents resolved in the period" in text
            assert "website,score,grade,score_at_period_start,change,malware,secured" in text
            row = next(line for line in text.splitlines() if line.startswith("Shop,"))
            assert ",100,fell " in row and ",Infected," in row and not row.startswith("Shop,90,A"), row
        else:
            assert body.startswith(b"%PDF")
