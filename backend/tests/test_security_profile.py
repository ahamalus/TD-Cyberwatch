"""Phase 7: security dashboard across websites and the website security profile with prioritised recommendations."""

from __future__ import annotations

from sqlalchemy import update

from app.db.session import platform_session
from app.models import Website
from app.security.profile import recommendations
from tests.test_monitoring_flow import _connect, _scan, _website
from tests.test_security import _staff

SHELL = "<?php if(isset($_REQUEST['c'])){ system($_REQUEST['c']); }\n"


def test_dashboard_profile_and_recommendations(alice, sftp_server, sftp_root, bob):
    sess, tid = alice
    acct = _connect(sess, tid, sftp_server)
    clean = _website(sess, tid, acct, name="Clean site")
    assert _scan(sess, tid, clean) == ["succeeded"]
    (sftp_root / "public_html" / "wp-content" / "uploads" / "cache.php").write_text(SHELL)
    hacked = _website(sess, tid, acct, name="Hacked site", url="https://hacked.alpha-site.com/")
    assert _scan(sess, tid, hacked) == ["succeeded"]
    with platform_session() as db:
        db.execute(update(Website).where(Website.id == hacked).values(last_tls_status="expiring"))
        db.commit()

    d = sess.get(f"/api/v1/tenants/{tid}/dashboard").json()["security"]
    names = [s["name"] for s in d["websites"]]
    assert names[0] == "Hacked site", "weakest first"
    hacked_row = d["websites"][0]
    assert hacked_row["cleaned"] == "infected" and hacked_row["score"] < 70 and hacked_row["top_issue"]
    # Both websites see the same files (same hosting folder): the clean one was scanned before the shell appeared.
    clean_row = next(s for s in d["websites"] if s["name"] == "Clean site")
    assert clean_row["score"] == 100 and clean_row["grade"] == "A"
    assert d["average_score"] == round((hacked_row["score"] + 100) / 2)
    assert d["grades"]["A"] == 1 and sum(d["grades"].values()) == 2
    assert d["cleaned"].get("infected") == 1 and d["risky_files"]["confirmed"] + d["risky_files"]["likely"] >= 1
    first = d["recommendations"][0]
    assert first["priority"] == "urgent" and first["website"] == "Hacked site" and "malicious code" in first["title"]
    assert d["trend"] and d["trend"][-1]["score"] == d["average_score"]

    items = sess.get(f"/api/v1/tenants/{tid}/websites").json()["items"]
    assert {i["name"]: i["security"]["grade"] for i in items}["Clean site"] == "A"

    p = sess.get(f"/api/v1/tenants/{tid}/websites/{hacked}/profile")
    assert p.status_code == 200, p.text
    prof = p.json()
    assert prof["website"]["name"] == "Hacked site" and prof["security"]["cleaned"]["status"] == "infected"
    assert prof["threats"]["files"][0]["path"] == "wp-content/uploads/cache.php"
    assert any(c["key"] == "wp_cron" and c["status"] == "not_checked" for c in prof["threats"]["persistence_checks"])
    assert prof["incidents"]["open_total"] >= 1 and prof["activity"]
    titles = [r["title"] for r in prof["recommendations"]]
    assert titles[0].startswith("Remove malicious code") and any("certificate" in t for t in titles)
    assert prof["recommendations"][0]["cyberwatch_can_fix"] == "yes"
    assert prof["coverage"]["overall"] in ("full", "partial") and prof["security"]["executive_summary"]

    bsess, btid = bob
    assert bsess.get(f"/api/v1/tenants/{btid}/websites/{hacked}/profile").status_code == 404

    staff = _staff("noc-posture@trustdata.example.com", ["noc_monitor"])
    posture = staff.get("/api/v1/ops/overview").json()["security_posture"]
    assert posture["websites"] == 2 and posture["infected"] == 1 and posture["grades"]["A"] == 1


def test_recommendations_for_gaps_and_outages(alice):
    sess, tid = alice
    r = sess.post(f"/api/v1/tenants/{tid}/websites", json={"name": "Brochure", "url": "https://brochure.example.com/"})
    assert r.status_code == 201, r.text
    with platform_session() as db:
        w = db.get(Website, r.json()["id"])
        w.last_tls_status, w.last_availability_status = "expired", "down"
        db.flush()
        recs = recommendations(db, w)
    titles = [x["title"] for x in recs]
    assert [x["priority"] for x in recs][:2] == ["urgent", "urgent"]
    assert "Fix the website's security certificate" in titles and "Bring the website back online" in titles
    assert recs[-1]["title"] == "Connect the website's hosting" and recs[-1]["target"] == "hosting/new"
