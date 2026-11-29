"""Phase 5: remediation plans (built from findings, run step by step or all at once, manual and blocked steps),
verification outcomes, permission fixes with undo, quarantine outside the web root where possible, the
Remediation Centre, the customer's read-only view, and the access rules."""

from __future__ import annotations

import os
import stat

import pytest
from sqlalchemy import select, update

from app.db.session import platform_session
from app.models import RemediationAction, SoftwareInstall
from app.services import investigation
from tests.conftest import run_dispatched
from tests.test_monitoring_flow import _scan
from tests.test_remediation import FIXER, hacked, wporg_files  # noqa: F401 - fixtures
from tests.test_security import _staff
from tests.test_vendor import wp_site  # noqa: F401 - fixture

HOSTILE_HTACCESS = "AddHandler application/x-httpd-php .jpg\n"


@pytest.fixture
def run_investigations(monkeypatch):
    def run_now(inv_id):
        with platform_session() as db:
            investigation.run(db, inv_id)
            db.commit()

    monkeypatch.setattr(investigation, "dispatch", run_now)


def _plan(h):
    r = h["eng"].get(f"/api/v1/ops/service-desk/{h['ticket']}/remediation-plan")
    assert r.status_code == 200, r.text
    return r.json()


def _steps(plan):
    return {(s["kind"], s["path"]): s for s in plan["steps"]}


def test_plan_run_verify_and_outcome(hacked, run_investigations):  # noqa: F811
    h = hacked
    site, eng, base = h["site"], h["eng"], f"/api/v1/ops/service-desk/{h['ticket']}/remediation-plan"
    loose = site / "wp-content" / "cache"
    loose.mkdir(parents=True)
    os.chmod(loose, 0o777)
    (site / "wp-content" / "uploads").mkdir(parents=True, exist_ok=True)
    (site / "wp-content" / "uploads" / ".htaccess").write_text(HOSTILE_HTACCESS)
    assert _scan(h["sess"], h["tid"], h["wid"]) == ["succeeded"]
    with platform_session() as db:  # an outdated plugin (vulnerability intelligence is off in tests)
        db.execute(update(SoftwareInstall).where(SoftwareInstall.slug == "hello-dolly").values(
            classification="outdated", latest_version="1.7.3", classification_detail="Hello Dolly 1.7.2 is older."))
        db.commit()

    assert _plan(h) == {"allowed": True, "blocked": None, "plan": None}
    r = eng.post(base)
    assert r.status_code == 200, r.text
    plan = r.json()["plan"]
    kinds = [s["kind"] for s in plan["steps"]]
    assert kinds[0] == "investigate" and kinds[-1] == "credentials", "evidence first, passwords last"
    st = _steps(plan)
    assert st[("unexpected_file", "wp-includes/class-wp-cache-helper.php")]["action"] == "quarantine"
    assert st[("core_file", "wp-admin/index.php")]["action"] == "restore_genuine"
    perm = st[("permissions", "wp-content/cache")]
    assert perm["expected_mode"] == "0o777" and "777 -> 755" in perm["title"]
    cfg = st[("config", "wp-content/uploads/.htaccess")]
    assert cfg["automated"] is False and cfg["action"] == "manual"
    comp = next(s for s in plan["steps"] if s["kind"] == "component")
    assert comp["status"] == "blocked" and "WordPress plugin connector" in comp["blocked_reason"]
    assert kinds.index("unexpected_file") < kinds.index("core_file"), "remove backdoors before restoring files"

    # Run every automated step.
    r = eng.post(f"{base}/run-all")
    assert r.status_code == 200, r.text
    assert r.json()["result"]["failed"] == 0
    plan = r.json()["plan"]
    st = _steps(plan)
    assert all(s["status"] == "done" for s in plan["steps"] if s["automated"])
    assert not (site / "wp-includes" / "class-wp-cache-helper.php").exists()
    assert "@eval" not in (site / "wp-admin" / "index.php").read_text()
    assert stat.S_IMODE(os.stat(loose).st_mode) == 0o755
    assert st[("permissions", "wp-content/cache")]["can_undo"]

    # Manual steps: a running step cannot be "marked"; skipping needs a reason.
    assert eng.post(f"{base}/steps/{cfg['id']}/run").status_code == 422
    assert eng.post(f"{base}/steps/{comp['id']}/mark", json={"skip": True}).status_code == 422
    assert eng.post(f"{base}/steps/{comp['id']}/mark", json={"skip": True,
                                                            "note": "Customer updates plugins themselves"}).status_code == 200
    assert eng.post(f"{base}/steps/{cfg['id']}/mark", json={"note": "Asked the host"}).status_code == 200

    # Verify: the .htaccess line is still there (only marked done), so verification fails on that step.
    r = eng.post(f"{base}/verify")
    assert r.status_code == 200 and r.json()["plan"]["status"] == "verifying"
    assert "succeeded" in run_dispatched()
    plan = _plan(h)["plan"]
    st = _steps(plan)
    assert plan["status"] == "needs_attention" and plan["outcome"]["result"] == "failed"
    assert st[("config", "wp-content/uploads/.htaccess")]["verification"] == "still_present"
    assert st[("unexpected_file", "wp-includes/class-wp-cache-helper.php")]["verification"] == "verified"
    assert st[("core_file", "wp-admin/index.php")]["verification"] == "verified"
    assert st[("permissions", "wp-content/cache")]["verification"] == "verified"
    assert plan["steps"][0]["verification"] == "verified", "investigation completed"
    assert next(s for s in plan["steps"] if s["kind"] == "component")["verification"] == "not_verifiable"
    assert next(s for s in plan["steps"] if s["kind"] == "credentials")["verification"] == "pending"

    # The customer sees the plan and the outcome (no fingerprints or action ids), and a message on the request.
    sess, tid = h["sess"], h["tid"]
    mine = sess.get(f"/api/v1/tenants/{tid}/tickets/{h['ticket']}/remediation-plan").json()["plan"]
    assert mine["outcome"]["result"] == "failed" and "expected_sha256" not in mine["steps"][1]
    msgs = sess.get(f"/api/v1/tenants/{tid}/tickets/{h['ticket']}").json()["messages"]
    assert any("Verification found remaining problems" in m["body"] for m in msgs)

    # The host fixes .htaccess; passwords are confirmed; verify again.
    (site / "wp-content" / "uploads" / ".htaccess").write_text("Options -Indexes\n")
    r = sess.post(f"/api/v1/tenants/{tid}/websites/{h['wid']}/attestations", json={
        "kinds": ["wp_admin_passwords", "hosting_password", "ftp_passwords", "database_password", "wp_salts"],
        "confirm": True})
    assert r.status_code == 201, r.text
    assert eng.post(f"{base}/verify").status_code == 200
    run_dispatched()
    plan = _plan(h)["plan"]
    assert plan["outcome"]["result"] == "verified", plan["outcome"]
    assert plan["status"] == "verified"
    assert plan["outcome"]["cleaned"] in ("Clean", "Cleaned")

    # Remediation Centre lists it with counts (no file paths); closed plans cannot be changed.
    centre = eng.get("/api/v1/ops/remediation").json()["items"]
    row = next(p for p in centre if p["id"] == plan["id"])
    assert row["result"] == "verified" and row["counts"]["total"] == len(plan["steps"]) and "steps" not in row
    assert eng.post(f"{base}/run-all").status_code == 422


def test_permission_fix_undo_and_stale_refusal(hacked):  # noqa: F811
    h = hacked
    site, eng, base = h["site"], h["eng"], f"/api/v1/ops/service-desk/{h['ticket']}/remediation-plan"
    f = site / "wp-content" / "open.txt"
    f.write_text("x")
    os.chmod(f, 0o666)
    assert _scan(h["sess"], h["tid"], h["wid"]) == ["succeeded"]
    plan = eng.post(base).json()["plan"]
    step = _steps(plan)[("permissions", "wp-content/open.txt")]
    os.chmod(f, 0o646)  # changed after the scan: the reviewed mode no longer matches
    plan = eng.post(f"{base}/steps/{step['id']}/run").json()["plan"]
    s = _steps(plan)[("permissions", "wp-content/open.txt")]
    assert s["status"] == "failed" and "changed since the last scan" in s["error"]
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o646, "nothing changed"

    os.chmod(f, 0o666)
    plan = eng.post(f"{base}/steps/{step['id']}/run").json()["plan"]
    s = _steps(plan)[("permissions", "wp-content/open.txt")]
    assert s["status"] == "done" and stat.S_IMODE(os.stat(f).st_mode) == 0o644
    r = eng.post(f"/api/v1/ops/service-desk/{h['ticket']}/remediation/actions/{s['action_id']}/undo")
    assert r.status_code == 200, r.text
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o666 and r.json()["status"] == "undone"


def test_only_the_assigned_engineer_with_a_grant_sees_and_runs_plans(hacked):  # noqa: F811
    h = hacked
    base = f"/api/v1/ops/service-desk/{h['ticket']}/remediation-plan"
    other = _staff("other-plan@trustdata.example.com", ["support_agent"])
    got = other.get(base).json()
    assert got["allowed"] is False and got["plan"] is None and "assigned" in got["blocked"]
    assert other.post(base).status_code == 422
    assert h["eng"].post(base).status_code == 200
    assert other.post(f"{base}/run-all").status_code == 422
    # Rebuilding replaces the previous plan.
    first = _plan(h)["plan"]["id"]
    assert h["eng"].post(base).json()["plan"]["id"] != first


@pytest.fixture
def subfolder_site(alice, sftp_server, sftp_root, wporg_files):  # noqa: F811
    """Monitoring and remediation logins reach the hosting folder; the website is its public_html subfolder, so a
    quarantine folder outside the web root is possible."""
    from tests.test_monitoring_flow import _website

    sess, tid = alice
    web = sftp_root / "hosting" / "public_html"
    (web / "wp-content" / "uploads").mkdir(parents=True, exist_ok=True)
    (web / "wp-content" / "uploads" / "shell.php").write_text("<?php system($_GET['c']);\n")
    (web / "index.php").write_text("<?php echo 'home';\n")
    (sftp_root / "hosting" / ".profile").write_text("# hosting account home\n")  # discovery reads a file here
    r = sess.post(f"/api/v1/tenants/{tid}/hosting-accounts", json={
        "name": "Hosting", "connector_type": "sftp", "hostname": "127.0.0.1", "port": sftp_server.port,
        "username": sftp_server.state.username, "root_path": "/hosting",
        "credential": {"kind": "password", "value": sftp_server.state.password}})
    assert r.status_code == 201, r.text
    run_dispatched()
    acct = r.json()["id"]
    wid = _website(sess, tid, acct)
    assert sess.patch(f"/api/v1/tenants/{tid}/websites/{wid}", json={"document_root": "public_html"}).status_code == 200
    assert _scan(sess, tid, wid) == ["succeeded"]
    sftp_server.state.extra_logins[FIXER[0]] = FIXER[1]
    sftp_server.state.write_users.add(FIXER[0])
    r = sess.put(f"/api/v1/tenants/{tid}/hosting-accounts/{acct}/remediation-access", json={
        "hostname": "127.0.0.1", "port": sftp_server.port, "username": FIXER[0], "root_path": "/hosting",
        "credential": {"kind": "password", "value": FIXER[1]}})
    assert r.status_code == 200 and r.json()["status"] == "ok", r.json()
    t = sess.post(f"/api/v1/tenants/{tid}/tickets", json={"subject": "Hacked", "category": "malware_cleanup",
                                                          "body": "Please clean", "website_id": wid}).json()
    eng = _staff("engineer2@trustdata.example.com", ["support_agent"])
    eng.post(f"/api/v1/ops/service-desk/{t['id']}/assign", json={})
    sess.post(f"/api/v1/tenants/{tid}/tickets/{t['id']}/remediation-approval",
              json={"scope": "Clean the site.", "confirm": True})
    return {"sess": sess, "tid": tid, "wid": wid, "ticket": t["id"], "eng": eng, "root": sftp_root, "web": web}


def test_quarantine_outside_the_web_root_and_undo(subfolder_site):
    h = subfolder_site
    base = f"/api/v1/ops/service-desk/{h['ticket']}/remediation-plan"
    plan = h["eng"].post(base).json()["plan"]
    step = next(s for s in plan["steps"] if s["path"] == "wp-content/uploads/shell.php")
    assert step["action"] == "quarantine"
    plan = h["eng"].post(f"{base}/steps/{step['id']}/run").json()["plan"]
    s = next(x for x in plan["steps"] if x["id"] == step["id"])
    assert s["status"] == "done", s
    loc = s["quarantine_location"]
    assert loc.startswith("/hosting/.cyberwatch-quarantine/") and loc.endswith("shell.php.quarantined")
    moved = h["root"] / loc.lstrip("/")
    assert moved.read_text() == "<?php system($_GET['c']);\n" and stat.S_IMODE(os.stat(moved).st_mode) == 0o400
    assert not (h["web"] / "wp-content" / "uploads" / "shell.php").exists()

    r = h["eng"].post(f"/api/v1/ops/service-desk/{h['ticket']}/remediation/actions/{s['action_id']}/undo")
    assert r.status_code == 200, r.text
    assert (h["web"] / "wp-content" / "uploads" / "shell.php").read_text() == "<?php system($_GET['c']);\n"
    assert not moved.exists(), "moved back, not copied"
    with platform_session() as db:
        a = db.execute(select(RemediationAction).where(RemediationAction.path == "wp-content/uploads/shell.php")).scalar_one()
        assert a.status == "undone"


def test_quarantine_inside_the_web_root_only_removes(hacked):  # noqa: F811
    h = hacked
    base = f"/api/v1/ops/service-desk/{h['ticket']}/remediation-plan"
    plan = h["eng"].post(base).json()["plan"]
    step = next(s for s in plan["steps"] if s["path"] == "wp-includes/class-wp-cache-helper.php")
    plan = h["eng"].post(f"{base}/steps/{step['id']}/run").json()["plan"]
    s = next(x for x in plan["steps"] if x["id"] == step["id"])
    assert s["status"] == "done" and s["quarantine_location"] is None, "login only reaches the web root"
    assert not (h["site"] / ".cyberwatch-quarantine").exists()
