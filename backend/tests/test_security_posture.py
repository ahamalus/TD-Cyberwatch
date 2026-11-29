"""Phase 4: structured threat explanations (technical and executive), the website security score with daily
history, and the separate cleaned/secured statuses with attestations."""

from __future__ import annotations

from datetime import date, timedelta
from types import SimpleNamespace

from sqlalchemy import select

from app.db.base import utcnow
from app.db.session import platform_session
from app.models import Incident, SecurityAttestation, SecurityScore, Website
from app.models.security import CREDENTIAL_KINDS
from app.security import explain, posture
from tests.test_monitoring_flow import _connect, _scan, _website

SHELL = "<?php if(isset($_REQUEST['c'])){ system($_REQUEST['c']); }\n"


def _inc(**kw):
    base = dict(detection_source="clamav", rule_key="clamav:X", title="t", summary="s", recommended_action="r",
                severity="critical", confidence="high", status="new", is_false_positive=False, website_id=1,
                requires_human_verification=False, affected_resources=[{"type": "file", "path": "wp-content/uploads/x.php"}])
    return SimpleNamespace(**{**base, **kw})


def _ev(source, content):
    return SimpleNamespace(source=source, content=content)


# ---------------------------------------------------------------- explanations


def test_explanations_cover_what_where_why_fix_can_we_fix_and_verify():
    e = explain.explain(_inc(), [_ev("malware_scan", {"official_release_match": None})])
    t, x = e["technical"], e["executive"]
    assert e["kind"] == "malware" and t["where"] == ["wp-content/uploads/x.php"]
    assert t["what"].startswith("Antivirus signature match") and t["fix"] and t["verify"]
    assert t["can_we_fix"]["answer"] == "yes" and "quarantine" in t["can_we_fix"]["how"]
    assert x["urgency"] == "immediate" and "blacklisted" in x["business_impact"]
    assert "Authorise CyberWatch" in x["action_needed"]

    genuine = explain.explain(_inc(), [_ev("malware_scan", {"official_release_match": "wordpress 6.7.1"})])
    assert genuine["technical"]["can_we_fix"]["answer"] == "no" and "false positive" in genuine["technical"]["fix"][0]

    cases = {
        ("vendor_checksum", "wordpress_core_modified"): ("integrity", "yes"),
        ("vendor_checksum", "wordpress_plugin_modified"): ("integrity", "partly"),
        ("persistence_check", "persistence_htaccess_handler"): ("persistence", "no"),
        ("persistence_check", "persistence_php_in_uploads"): ("persistence", "partly"),
        ("access_log", "log:login_bruteforce"): ("log", "no"),
        ("access_log", "log:flagged_file_accessed"): ("log", "partly"),
        ("availability_check", "availability:timeout"): ("availability", "no"),
        ("tls_check", "tls:expiring"): ("tls", "no"),
        ("connector", "host_key_mismatch"): ("monitoring", "no"),
        ("file_integrity_heuristic", "script_in_upload_dir"): ("integrity", "partly"),
    }
    for (src, rule), (kind, can) in cases.items():
        r = explain.explain(_inc(detection_source=src, rule_key=rule, severity="medium"), [])
        assert (r["kind"], r["technical"]["can_we_fix"]["answer"]) == (kind, can), (src, rule)
        assert r["executive"]["urgency"] == "this_week" and r["technical"]["fix"] and r["technical"]["verify"]

    code = explain.explain(_inc(detection_source="code_risk", rule_key="code_risk_critical"),
                           [_ev("code_risk_analysis", {"mode": "injected",
                                                       "false_positive": {"likelihood": "unlikely", "reason": "x"}})])
    assert "restore the official copy" in code["technical"]["can_we_fix"]["how"]
    assert "False positive: unlikely" in code["technical"]["why"]

    done = explain.explain(_inc(status="resolved"), [])
    assert done["executive"]["headline"].startswith("Resolved:") and done["executive"]["urgency"] == "routine"
    fp = explain.explain(_inc(status="closed", is_false_positive=True), [])
    assert fp["executive"]["headline"].startswith("Closed as a false alarm")
    review = explain.explain(_inc(detection_source="yara", requires_human_verification=True, severity="high"), [])
    assert review["executive"]["action_needed"].startswith("Have someone confirm")


def test_grades():
    assert [posture.grade_of(s) for s in (100, 90, 89, 80, 79, 70, 60, 59, 0, None)] == [
        "A", "A", "B", "B", "C", "C", "D", "F", "F", None]


# ---------------------------------------------------------------- end to end


def _security(sess, tid, wid):
    r = sess.get(f"/api/v1/tenants/{tid}/websites/{wid}/security")
    assert r.status_code == 200, r.text
    return r.json()


def _checks(rep):
    return {c["key"]: c["status"] for c in rep["secured"]["checks"]}


def test_score_cleaned_and_secured_through_a_compromise(alice, sftp_server, sftp_root, bob):
    sess, tid = alice
    web = sftp_root / "public_html"
    acct = _connect(sess, tid, sftp_server)
    wid = _website(sess, tid, acct)

    rep = _security(sess, tid, wid)
    assert rep["score"] is None and "Not enough data" in rep["reason"], "never scanned: no score, not 100"
    assert rep["cleaned"]["status"] == "not_verified" and rep["secured"]["status"] == "not_verified"

    # Clean site: full score, but "secured" is never claimed while checks are blocked.
    assert _scan(sess, tid, wid) == ["succeeded"]
    rep = _security(sess, tid, wid)
    assert (rep["score"], rep["grade"]) == (100, "A")
    assert rep["cleaned"]["status"] == "clean"
    checks = _checks(rep)
    assert checks["malware"] == "pass" and checks["persistence"] == "pass" and checks["software"] == "not_applicable"
    assert checks["wp_cron"] == checks["admin_accounts"] == checks["db_injection"] == "not_checked"
    assert checks["credentials"] == "not_applicable"
    assert rep["secured"]["status"] == "not_verified"
    assert rep["secured"]["label"].startswith("Secured: not verified - ") and "cron jobs" in rep["secured"]["label"]
    assert "scores 100/100 (grade A)" in rep["executive_summary"]
    with platform_session() as db:
        row = db.execute(select(SecurityScore).where(SecurityScore.website_id == wid)).scalar_one()
        assert (row.day, row.score, row.cleaned_status) == (utcnow().date(), 100, "clean"), "recorded by the scan"

    # Compromise: a web shell in uploads.
    (web / "wp-content/uploads/cache.php").write_text(SHELL)
    assert _scan(sess, tid, wid) == ["succeeded"]
    rep = _security(sess, tid, wid)
    assert rep["cleaned"]["status"] == "infected" and rep["score"] < 70
    assert rep["secured"]["status"] == "not_secured" and rep["secured"]["compromise_at"]
    checks = _checks(rep)
    assert checks["malware"] == "fail" and checks["credentials"] == "missing" and checks["entry_point"] == "missing"
    malware = next(c for c in rep["components"] if c["key"] == "malware")
    assert malware["deduction"] >= 25 and any("cache.php" in i for i in malware["items"])
    assert "malicious code on the site" in rep["executive_summary"]
    assert any(line.startswith("-") for line in rep["technical_summary"])

    # The incident explains itself.
    with platform_session() as db:
        incs = db.execute(select(Incident).where(Incident.website_id == wid)).scalars().all()
    detail = sess.get(f"/api/v1/tenants/{tid}/incidents/{incs[0].id}").json()
    assert {"technical", "executive", "kind"} <= set(detail["explanation"])
    assert detail["explanation"]["technical"]["can_we_fix"]["answer"] in ("yes", "partly")

    # Clean-up: file removed, incidents resolved. Cleaned, but not secured until passwords are confirmed.
    (web / "wp-content/uploads/cache.php").unlink()
    assert _scan(sess, tid, wid) == ["succeeded"]
    for i in incs:
        r = sess.post(f"/api/v1/tenants/{tid}/incidents/{i.id}/status", json={"status": "resolved", "note": "removed"})
        assert r.status_code == 200, r.text
    rep = _security(sess, tid, wid)
    assert rep["cleaned"]["status"] == "cleaned" and rep["cleaned"]["label"] == "Cleaned"
    assert rep["secured"]["status"] == "not_secured" and _checks(rep)["credentials"] == "missing"
    cleanup = next(c for c in rep["components"] if c["key"] == "cleanup")
    assert cleanup["deduction"] == 10

    # Attestations: must confirm; then credentials and entry point pass, leaving only the blocked checks.
    url = f"/api/v1/tenants/{tid}/websites/{wid}/attestations"
    assert sess.post(url, json={"kinds": ["hosting_password"], "confirm": False}).status_code == 422
    assert sess.post(url, json={"kinds": ["nonsense"], "confirm": True}).status_code == 422
    r = sess.post(url, json={"kinds": [*CREDENTIAL_KINDS, "entry_point"], "confirm": True,
                             "note": "Rotated by the host on request"})
    assert r.status_code == 201, r.text
    rep = _security(sess, tid, wid)
    checks = _checks(rep)
    assert checks["credentials"] == "pass" and checks["entry_point"] == "pass"
    assert rep["secured"]["status"] == "not_verified", "blocked checks keep it from 'secured'"
    assert rep["score"] == 100 and next(c for c in rep["components"] if c["key"] == "cleanup")["deduction"] == 0
    assert {a["kind"] for a in rep["secured"]["attestations"]} >= set(CREDENTIAL_KINDS)

    # Attestations made before a later compromise do not count for it.
    with platform_session() as db:
        for a in db.execute(select(SecurityAttestation).where(SecurityAttestation.website_id == wid)).scalars():
            a.attested_at = utcnow() - timedelta(days=30)
        db.commit()
    assert _checks(_security(sess, tid, wid))["credentials"] == "missing"

    # Isolation.
    bsess, btid = bob
    assert bsess.get(f"/api/v1/tenants/{btid}/websites/{wid}/security").status_code == 404
    assert bsess.post(f"/api/v1/tenants/{btid}/websites/{wid}/attestations",
                      json={"kinds": ["wp_salts"], "confirm": True}).status_code == 404


def test_history_and_trend(alice, sftp_server):
    sess, tid = alice
    acct = _connect(sess, tid, sftp_server)
    wid = _website(sess, tid, acct)
    assert _scan(sess, tid, wid) == ["succeeded"]
    with platform_session() as db:
        w = db.get(Website, wid)
        for days, score in ((10, 60), (8, 70)):
            db.add(SecurityScore(tenant_id=w.tenant_id, website_id=w.id, day=date.today() - timedelta(days=days),
                                 score=score, grade=posture.grade_of(score), components=[], cleaned_status="clean",
                                 secured_status="not_verified"))
        db.commit()
        assert posture.record_all(db)["websites"] == 1
        db.commit()
    rep = _security(sess, tid, wid)
    assert [h["score"] for h in rep["history"]] == [60, 70, 100]
    assert rep["trend_7d"] == 30 and "up 30 points on last week" in rep["executive_summary"]


def test_daily_scores_are_scheduled_with_catch_up():
    from app.workers import tasks
    from app.workers.celery_app import celery_app

    assert celery_app.conf.beat_schedule["security-scores"]["task"] == "cw.security_scores"
    assert tasks.DAILY_CATCH_UP["security_scores"] == "cw.security_scores"
