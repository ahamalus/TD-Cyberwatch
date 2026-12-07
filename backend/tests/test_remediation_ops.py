"""Controlled Remediation Engine (Phase B): backup evidence, the approval centre, the plugin update engine, disable /
remove / quarantine / purge, rollback, verification and history. Everything runs against the in-process SFTP server
and a fake wordpress.org; no real website is ever contacted."""

from __future__ import annotations

import hashlib
import io
import os
import socket
import stat
import zipfile
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.core.http import set_transport_factory
from app.db.base import utcnow
from app.db.session import platform_session
from app.models import (
    AuditEvent,
    IntelProviderStatus,
    RemediationOperation,
    SoftwareInstall,
    VulnerabilityFinding,
    VulnerabilityRecord,
)
from app.services import remediation_ops
from app.services import remediation_packages as packages
from tests.conftest import run_dispatched
from tests.test_monitoring_flow import _scan, _website
from tests.test_remediation import FIXER
from tests.test_security import _staff
from tests.test_vendor import CORE_FILES, PLUGIN_FILES, FakeWordPressOrg

NEW_PLUGIN = {
    "hello.php": "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.3\nRequires at least: 6.0\n*/\necho 'hi again';\n",
    "readme.txt": "Hello Dolly readme 1.7.3\n",
    "includes/lyrics.php": "<?php return ['Hello, Dolly'];\n",
}
DB_PLUGIN = {**NEW_PLUGIN, "includes/install.php": "<?php define('HELLO_DB_VERSION', '3');\n"}
OLD_DB_MARKER = "<?php define('HELLO_DB_VERSION', '2');\n"


def _md5(s: bytes) -> str:
    return hashlib.md5(s, usedforsecurity=False).hexdigest()


def _zip(files: dict[str, str], top: str = "hello-dolly", extra: list | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for rel, body in files.items():
            z.writestr(f"{top}/{rel}", body)
        for info, body in extra or []:
            z.writestr(info, body)
    return buf.getvalue()


class FakeWordPressPackages(FakeWordPressOrg):
    """wordpress.org with a 1.7.3 release of Hello Dolly (zip + published checksums)."""

    def __init__(self):
        super().__init__()
        self.release = dict(NEW_PLUGIN)
        self.zip_override: bytes | None = None
        self.old_files = dict(PLUGIN_FILES)

    def handler(self, request: httpx.Request) -> httpx.Response:
        host, path = request.headers["host"], request.url.path
        self.calls.append(f"{host}{path}")
        if host == "downloads.wordpress.org" and path == "/plugin/hello-dolly.1.7.3.zip":
            return httpx.Response(200, content=self.zip_override or _zip(self.release))
        if host == "downloads.wordpress.org" and path == "/plugin-checksums/hello-dolly/1.7.3.json":
            return httpx.Response(200, json={"files": {p: {"md5": _md5(c.encode()),
                                                           "sha256": hashlib.sha256(c.encode()).hexdigest()}
                                                       for p, c in self.release.items()}})
        if host == "downloads.wordpress.org" and path == "/plugin-checksums/hello-dolly/1.7.2.json":
            return httpx.Response(200, json={"files": {p: {"md5": _md5(c.encode()),
                                                           "sha256": hashlib.sha256(c.encode()).hexdigest()}
                                                       for p, c in self.old_files.items()}})
        return super().handler(request)


@pytest.fixture
def wporg_pkgs(monkeypatch):
    fake = FakeWordPressPackages()
    real = socket.getaddrinfo
    hosts = ("api.wordpress.org", "downloads.wordpress.org", "core.svn.wordpress.org", "plugins.svn.wordpress.org")

    def resolve(host, port, *a, **k):
        if host in hosts:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.143.164.251", port))]
        return real(host, port, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(get_settings(), "vendor_checksums_enabled", True)
    set_transport_factory(lambda: httpx.MockTransport(fake.handler))
    yield fake
    set_transport_factory(None)


@pytest.fixture
def probe(monkeypatch):
    state = {"outcome": "up", "exposed": set(), "requested": []}
    monkeypatch.setattr(remediation_ops, "probe_availability", lambda url: (state["outcome"], "HTTP 200"))

    def absent(url):
        state["requested"].append(url)
        hit = any(url.endswith(p) for p in state["exposed"])
        return (not hit, "HTTP 200" if hit else "HTTP 404")

    monkeypatch.setattr(remediation_ops, "probe_absent", absent)
    return state


def _site(sftp_root, extra_plugin: dict[str, str] | None = None):
    web = sftp_root / "hosting" / "public_html"
    for rel, content in CORE_FILES.items():
        (web / rel).parent.mkdir(parents=True, exist_ok=True)
        (web / rel).write_text(content)
    plugin = web / "wp-content" / "plugins" / "hello-dolly"
    plugin.mkdir(parents=True)
    for rel, content in {**PLUGIN_FILES, **(extra_plugin or {})}.items():
        (plugin / rel).parent.mkdir(parents=True, exist_ok=True)
        (plugin / rel).write_text(content)
    (web / "wp-content" / "uploads").mkdir(parents=True)
    (web / "wp-content" / "uploads" / "shell.php").write_text("<?php system($_GET['c']);\n")
    (web / "wp-content" / "uploads" / "x.php").write_text("<?php eval($_POST['z']);\n")
    (web / "wp-content" / "uploads" / "evil").mkdir()
    (web / "wp-content" / "uploads" / "evil" / "a.php").write_text("<?php assert($_GET['a']);\n")
    (web / "wp-content" / "uploads" / "evil" / "b.txt").write_text("notes\n")
    (sftp_root / "hosting" / ".profile").write_text("# home\n")
    return web


def _setup(alice, sftp_server, sftp_root, *, outer: bool = True, extra_plugin=None, engineer="eng-ops@trustdata.example.com"):
    sess, tid = alice
    web = _site(sftp_root, extra_plugin)
    with platform_session() as db:
        db.add(VulnerabilityRecord(source="wordfence", external_id="wf-hello-1", component_type="plugin",
                                   slug="hello-dolly", title="Hello Dolly <= 1.7.2 - Arbitrary File Upload",
                                   cve="CVE-2026-0001", cvss_score=9.8, cvss_rating="Critical",
                                   affected=[{"from": "*", "from_inclusive": True, "to": "1.7.2",
                                              "to_inclusive": True}], patched_versions=["1.7.3"], references=[]))
        db.merge(IntelProviderStatus(provider="wordfence", state="ok", last_success_at=utcnow()))
        db.commit()
    r = sess.post(f"/api/v1/tenants/{tid}/hosting-accounts", json={
        "name": "Hosting", "connector_type": "sftp", "hostname": "127.0.0.1", "port": sftp_server.port,
        "username": sftp_server.state.username, "root_path": "/hosting" if outer else "/hosting/public_html",
        "credential": {"kind": "password", "value": sftp_server.state.password}})
    assert r.status_code == 201, r.text
    run_dispatched()
    acct = r.json()["id"]
    wid = _website(sess, tid, acct)
    if outer:
        assert sess.patch(f"/api/v1/tenants/{tid}/websites/{wid}", json={"document_root": "public_html"}).status_code == 200
    assert _scan(sess, tid, wid) == ["succeeded"]
    sftp_server.state.extra_logins[FIXER[0]] = FIXER[1]
    sftp_server.state.write_users.add(FIXER[0])
    root = "/hosting" if outer else "/hosting/public_html"
    r = sess.put(f"/api/v1/tenants/{tid}/hosting-accounts/{acct}/remediation-access", json={
        "hostname": "127.0.0.1", "port": sftp_server.port, "username": FIXER[0], "root_path": root,
        "credential": {"kind": "password", "value": FIXER[1]}})
    assert r.status_code == 200 and r.json()["status"] == "ok", r.json()
    t = sess.post(f"/api/v1/tenants/{tid}/tickets", json={"subject": "Fix vulnerable plugin", "category":
                                                          "malware_cleanup", "body": "Please fix",
                                                          "website_id": wid}).json()
    eng = _staff(engineer, ["support_agent"])
    eng.post(f"/api/v1/ops/service-desk/{t['id']}/assign", json={})
    sess.post(f"/api/v1/tenants/{tid}/tickets/{t['id']}/remediation-approval",
              json={"scope": "Update vulnerable components and clean the site.", "confirm": True})
    host = sess.get(f"/api/v1/tenants/{tid}/websites/{wid}").json()["hostname"]
    return {"sess": sess, "tid": tid, "wid": wid, "ticket": t["id"], "eng": eng, "root": sftp_root, "web": web,
            "plugin": web / "wp-content" / "plugins" / "hello-dolly", "host": host,
            "ops": f"/api/v1/ops/service-desk/{t['id']}/remediation", "app": f"/api/v1/tenants/{tid}/remediation"}


@pytest.fixture
def site(alice, sftp_server, sftp_root, wporg_pkgs, probe):
    return _setup(alice, sftp_server, sftp_root, extra_plugin={"custom-settings.json": '{"colour": "blue"}\n',
                                                               "includes/lyrics.php": "<?php return [];\n"})


def _member(sess, tid, email, role):
    from app.core.security import new_token, token_digest
    from app.models import Invitation
    from tests.conftest import register_and_login

    assert sess.post(f"/api/v1/tenants/{tid}/invitations", json={"email": email, "role": role}).status_code == 201
    tok = new_token()
    with platform_session() as db:
        inv = db.execute(select(Invitation).where(Invitation.email == email)).scalar_one()
        inv.token_digest = token_digest(tok)
        db.commit()
    member, _ = register_and_login(email, "Other Org")
    assert member.post("/api/v1/invitations/accept", json={"token": tok}).status_code == 200
    return member


def _propose(h, **body):
    return h["eng"].post(f"{h['ops']}/operations", json=body)


def _backup(h, hours_ago: float = 2, restore_tested=False):
    r = h["sess"].post(f"{h['app']}/backups", json={
        "website_id": h["wid"], "backup_at": (utcnow() - timedelta(hours=hours_ago)).isoformat(),
        "backup_type": "Full cPanel backup", "location": "cPanel > Backup > Home directory",
        "statement": "I made a full backup of files and database today.", "restore_tested": restore_tested,
        "confirm": True})
    assert r.status_code == 200, r.text
    return r.json()


def _approve(h, op_id, **extra):
    body = {"confirm": True, "backup_acknowledged": True, "typed_hostname": h["host"], **extra}
    return h["sess"].post(f"{h['app']}/operations/{op_id}/approve", json=body)


def _execute(h, op_id):
    return h["eng"].post(f"{h['ops']}/operations/{op_id}/execute")


def _tree(path) -> dict[str, str]:
    out = {}
    for dirpath, _, names in os.walk(path):
        for n in names:
            full = os.path.join(dirpath, n)
            out[os.path.relpath(full, path)] = open(full).read()
    return out


# ------------------------------------------------------------------ A. backup verification


def test_backup_levels_policy_and_cpanel_parsing(site):
    h = site
    r = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.3")
    assert r.status_code == 200, r.text
    op = r.json()
    # No evidence: approval is blocked, and the refusal is audited. No override exists.
    r = _approve(h, op["id"])
    assert r.status_code == 422 and r.json()["error"]["code"] == "backup_required"
    # Stale evidence does not count.
    old = _backup(h, hours_ago=100)
    assert old["level"] == "owner_confirmed" and old["self_attested"] and not old["fresh"]
    assert _approve(h, op["id"]).json()["error"]["code"] == "backup_required"
    fresh = _backup(h)
    assert fresh["fresh"] and fresh["level_label"] == "Owner confirmed (self-attested)"
    listing = h["sess"].get(f"{h['app']}/backups", params={"website_id": h["wid"]}).json()
    assert [b["level"] for b in listing["items"]] == ["owner_confirmed", "owner_confirmed"]
    # A future date is refused.
    r = h["sess"].post(f"{h['app']}/backups", json={**{"website_id": h["wid"], "backup_type": "x" * 3, "location": "here",
                                                       "statement": "a backup was made", "confirm": True},
                                                    "backup_at": (utcnow() + timedelta(days=1)).isoformat()})
    assert r.status_code == 422
    # The SFTP-connected site cannot be checked in cPanel: recorded as unavailable, never as verified.
    r = h["eng"].post(f"{h['ops']}/backup-check")
    assert r.status_code == 200 and r.json()["level"] == "unavailable" and not r.json()["sufficient"]
    with platform_session() as db:
        assert db.execute(select(AuditEvent).where(AuditEvent.action == "remediation.operation_approval_refused")).first()

    from app.services.backups import _parse_backups, _when

    assert _parse_backups(["2026-12-01", "2026-12-05"])[1]["date"] == "2026-12-05"
    items = _parse_backups([{"date": "2026-12-05T01:00:00", "size": "123456", "type": "full"}, 7, None])
    assert items == [{"date": "2026-12-05T01:00:00", "size": 123456, "type": "full", "status": None, "location": None}]
    assert _parse_backups("garbage") == [] and _when("not a date") is None and _when("1764900000").year == 2025


def test_cpanel_backup_levels(monkeypatch, alice):
    """cPanel answers are recorded exactly: dates without sizes are only 'exists'; date+size is metadata only."""
    from app.connectors import cpanel
    from app.models import HostingAccount, Website
    from app.services import backups
    from app.services.audit import SYSTEM_ACTOR

    sess, tid = alice
    answers = {"v": [{"date": utcnow().strftime("%Y-%m-%d"), "size": 5000}]}
    monkeypatch.setattr(cpanel.CPanelClient, "call", lambda self, m, f, q: answers["v"])
    monkeypatch.setattr(cpanel.CPanelClient, "__init__", lambda self, *a, **k: None)
    with platform_session() as db:
        import uuid

        acct = HostingAccount(id=uuid.uuid4(), tenant_id=tid, name="cp", connector_type="cpanel_uapi",
                              hostname="cp.example.com", port=2083, username="u", root_path="/home/u", status="ok")
        db.add(acct)
        w = Website(id=uuid.uuid4(), tenant_id=tid, name="cp", url="https://cp.example.com", hostname="cp.example.com",
                    hosting_account_id=acct.id)
        db.add(w)
        db.flush()
        from app.connectors import registry

        class Conn:
            def _client(self):
                return cpanel.CPanelClient()

        monkeypatch.setattr(registry, "build_connector", lambda *a, **k: Conn())
        assert backups.check_cpanel(db, w, SYSTEM_ACTOR, None).level == "metadata_verified"
        answers["v"] = ["2026-12-05"]
        v = backups.check_cpanel(db, w, SYSTEM_ACTOR, None)
        assert v.level == "exists" and "not enough" in v.detail
        answers["v"] = []
        assert backups.check_cpanel(db, w, SYSTEM_ACTOR, None).level == "failed"
        assert backups.policy_check(db, w.id, "plugin_update").ok is False, "latest says failed"
        assert backups.policy_check(db, w.id, "scan").ok is True
        assert backups.policy_check(db, w.id, "database_change").ok is False, "never automatic"
        db.rollback()


# ------------------------------------------------------------------ B. approval centre, binding, RBAC


def test_approval_rules_binding_and_rbac(site, alice, bob):
    h = site
    op = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.3").json()
    assert op["status"] == "pending_approval" and op["risk"] == "high"
    p = op["proposal"]
    for key in ("organisation", "website", "findings", "component", "target_version", "expected_outcome", "risks",
                "rollback_plan", "checks", "policy", "confirmation"):
        assert p.get(key) is not None, key
    assert p["findings"][0]["cve"] == "CVE-2026-0001" and p["severity"] == "critical"
    assert p["confirmation"]["hostname"] is True
    assert {c["key"] for c in p["checks"]} >= {"path", "installed", "target", "vulnerability", "checksums"}
    # Idempotency: the same key returns the same proposal.
    k = {"Idempotency-Key": "abc-123"}
    a = h["eng"].post(f"{h['ops']}/operations", json={"kind": "component_disable", "product": "wordpress-plugin",
                                                      "slug": "hello-dolly"}, headers=k).json()
    b = h["eng"].post(f"{h['ops']}/operations", json={"kind": "component_disable", "product": "wordpress-plugin",
                                                      "slug": "hello-dolly"}, headers=k).json()
    assert a["id"] == b["id"]
    # Executing before approval is refused.
    assert _execute(h, op["id"]).json()["error"]["code"] == "bad_state"
    _backup(h)
    # High risk: the hostname must be typed.
    r = _approve(h, op["id"], typed_hostname="wrong.example.com")
    assert r.status_code == 422 and r.json()["error"]["code"] == "confirmation_required"
    assert _approve(h, op["id"], backup_acknowledged=False).status_code == 422
    # Other tenants cannot see or approve it.
    bsess, btid = bob
    assert bsess.get(f"/api/v1/tenants/{btid}/remediation/operations/{op['id']}").status_code == 404
    assert bsess.post(f"/api/v1/tenants/{h['tid']}/remediation/operations/{op['id']}/approve",
                      json={"confirm": True, "backup_acknowledged": True}).status_code in (403, 404)
    # Staff with an access grant never approve (the permission cannot be granted to staff).
    r = h["eng"].post(f"{h['app']}/operations/{op['id']}/approve", json={"confirm": True, "backup_acknowledged": True,
                                                                         "typed_hostname": h["host"]})
    assert r.status_code == 403
    # A viewer cannot approve.
    viewer = _member(h["sess"], h["tid"], "viewer-rm@example.com", "viewer")
    assert viewer.get(f"{h['app']}/operations").status_code == 200
    assert viewer.post(f"{h['app']}/operations/{op['id']}/approve",
                       json={"confirm": True, "backup_acknowledged": True}).status_code == 403
    # Approve; a second approved change on the same component is refused (one at a time).
    r = _approve(h, op["id"])
    assert r.status_code == 200 and r.json()["status"] == "approved" and r.json()["approval_expires_at"]
    assert r.json()["backup"]["level"] == "owner_confirmed"
    r = _approve(h, a["id"])
    assert r.status_code == 422 and r.json()["error"]["code"] == "conflict"

    # Material change after approval: the installed version changes -> approval withdrawn, re-approval needed.
    with platform_session() as db:
        inst = db.execute(select(SoftwareInstall).where(SoftwareInstall.slug == "hello-dolly")).scalar_one()
        inst.version = "1.7.1"
        db.commit()
    r = _execute(h, op["id"])
    assert r.status_code == 422 and r.json()["error"]["code"] == "reapproval_required"
    d = h["sess"].get(f"{h['app']}/operations/{op['id']}").json()
    assert d["status"] == "pending_approval" and d["approved_by"] is None
    assert any(e["step"] == "material_change" for e in d["events"])
    with platform_session() as db:
        inst = db.execute(select(SoftwareInstall).where(SoftwareInstall.slug == "hello-dolly")).scalar_one()
        inst.version = "1.7.2"
        db.commit()
    # Approval expiry.
    assert _approve(h, op["id"]).status_code == 200
    with platform_session() as db:
        o = db.get(RemediationOperation, __import__("uuid").UUID(op["id"]))
        o.approval_expires_at = utcnow() - timedelta(minutes=1)
        db.commit()
    r = _execute(h, op["id"])
    assert r.json()["error"]["code"] == "approval_expired"
    assert h["sess"].get(f"{h['app']}/operations/{op['id']}").json()["status"] == "expired"
    # Reject / request info need a reason; the proposer cannot decide on their own change.
    op2 = _propose(h, kind="file_quarantine", files=[{"path": "wp-content/uploads/shell.php"}]).json()
    assert h["sess"].post(f"{h['app']}/operations/{op2['id']}/decision", json={"decision": "reject"}).status_code == 422
    r = h["sess"].post(f"{h['app']}/operations/{op2['id']}/decision",
                       json={"decision": "request_info", "note": "Why this file?"})
    assert r.json()["status"] == "info_requested"
    r = h["sess"].post(f"{h['app']}/operations/{op2['id']}/decision", json={"decision": "reject", "note": "Needed"})
    assert r.json()["status"] == "rejected"
    assert _approve(h, op2["id"]).json()["error"]["code"] == "bad_state"
    with platform_session() as db:
        o = db.get(RemediationOperation, __import__("uuid").UUID(op2["id"]))
        o.status = "pending_approval"  # not committed
        with pytest.raises(remediation_ops.OperationError, match="proposed a change cannot approve"):
            remediation_ops.approve(db, o, user_id=o.requested_by, actor=None, confirm=True, backup_acknowledged=True,
                                    typed_hostname=h["host"], phrase=None, note=None)


def test_unknown_or_guided_operations_are_refused(site):
    h = site
    for body in ({"kind": "database_change"}, {"kind": "core_update"}):
        assert _propose(h, **body).status_code == 422
    r = _propose(h, kind="plugin_update", slug="elementor-pro", target_version="3.30.0")
    assert r.status_code == 422 and r.json()["error"]["code"] in ("manual_only", "not_found")
    r = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.1")
    assert r.status_code == 422 and r.json()["error"]["code"] == "precheck_failed"
    r = _propose(h, kind="folder_quarantine", folder="wp-content/plugins")
    assert r.status_code == 422 and "never quarantined" in r.json()["error"]["message"]
    r = _propose(h, kind="folder_quarantine", folder="../etc")
    assert r.status_code == 422
    r = _propose(h, kind="file_quarantine", files=[{"path": "wp-includes/version.php"}])
    assert r.status_code == 422 and "restore it instead" in r.json()["error"]["message"]
    # The premium rule: a component wordpress.org does not host is a guided manual update.
    from app.models import ComponentRelease

    with platform_session() as db:
        db.add(ComponentRelease(component_type="plugin", slug="hello-dolly", status="not_found", fetched_at=utcnow()))
        db.commit()
    r = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.3")
    assert r.status_code == 422 and r.json()["error"]["code"] == "manual_only"
    assert "never downloaded from another source" in r.json()["error"]["message"]


def test_engineer_gate_applies(site):
    h = site
    other = _staff("other-eng@trustdata.example.com", ["support_agent"])
    r = other.post(f"{h['ops']}/operations", json={"kind": "file_quarantine",
                                                   "files": [{"path": "wp-content/uploads/shell.php"}]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "not_permitted"
    listing = other.get(f"{h['ops']}/operations").json()
    assert listing["blocked"] and listing["update_candidates"] == [] and listing["backups"] == []


# ------------------------------------------------------------------ C. update engine


def test_plugin_update_end_to_end_with_verification_and_rollback(site, wporg_pkgs, probe):
    h = site
    cands = h["eng"].get(f"{h['ops']}/operations").json()["update_candidates"]
    hd = next(c for c in cands if c["slug"] == "hello-dolly")
    assert hd["fix_version"] == "1.7.3" and hd["open_findings"] == 1 and not hd["manual_only"]
    op = _propose(h, kind="plugin_update", slug="hello-dolly", target_version=hd["suggested_target"]).json()
    _backup(h)
    assert _approve(h, op["id"]).status_code == 200
    original = _tree(h["plugin"])
    r = _execute(h, op["id"])
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status"] == "verifying", d["status_detail"]
    assert d["db_upgrade"] == "not_detected"
    tree = _tree(h["plugin"])
    assert tree["hello.php"] == NEW_PLUGIN["hello.php"] and tree["includes/lyrics.php"] == NEW_PLUGIN["includes/lyrics.php"]
    assert tree["custom-settings.json"] == '{"colour": "blue"}\n', "site-specific settings preserved"
    prev = h["root"] / d["after"]["previous_location"].lstrip("/")
    assert d["after"]["previous_kept"] and prev.is_dir() and _tree(prev) == original, "kept outside the web root"
    assert str(prev).startswith(str(h["root"] / "hosting" / ".cyberwatch-quarantine"))
    steps = [e["step"] for e in d["events"]]
    for s in ("approved", "started", "download", "integrity", "archive_validation", "original_recorded", "staged",
              "replaced", "read_back", "db_upgrade"):
        assert s in steps, s
    assert not list((h["root"] / "hosting" / ".cyberwatch-staging").iterdir()), "staging cleaned by the swap"

    # Verification after the rescan: the version is 1.7.3, the vulnerability no longer applies, the site responds.
    run_dispatched()
    d = h["sess"].get(f"{h['app']}/operations/{op['id']}").json()
    assert d["status"] == "resolved", d["verification"]
    assert d["outcome"] == "resolved" and all(c["ok"] for c in d["verification"]["checks"])
    with platform_session() as db:
        f = db.execute(select(VulnerabilityFinding).where(VulnerabilityFinding.slug == "hello-dolly")).scalar_one()
        assert f.status == "remediated"
        o = db.execute(select(RemediationOperation)).scalars().first()
        from app.services import storage

        raw = storage.get(o.tenant_id, o.archive_key)
        assert b"Hello Dolly" not in raw, "the rollback archive is encrypted at rest"

    # Rollback by the customer: the previous version comes back, verified file by file.
    r = h["sess"].post(f"{h['app']}/operations/{op['id']}/rollback")
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "rolled_back" and "verified" in r.json()["rollback"]["detail"]
    assert _tree(h["plugin"]) == original
    run_dispatched()
    # History, filters and export.
    listing = h["sess"].get(f"{h['app']}/operations", params={"status": "rolled_back"}).json()
    assert [i["reference"] for i in listing["items"]] == [d["reference"]] and listing["counts"]["rolled_back"] == 1
    csv = h["sess"].get(f"{h['app']}/operations/export.csv")
    assert csv.status_code == 200 and d["reference"] in csv.text and "proposal_hash" in csv.text
    with platform_session() as db:
        acts = [a.action for a in db.execute(select(AuditEvent).where(
            AuditEvent.action.like("remediation.operation_%")).order_by(AuditEvent.occurred_at)).scalars()]
        for a in ("proposed", "approved", "started", "executed", "verified", "rollback_started", "rolled_back"):
            assert f"remediation.operation_{a}" in acts, a
        details = str([e.details for e in db.execute(select(AuditEvent)).scalars()])
        assert FIXER[1] not in details, "no credentials in the audit trail"


def test_update_in_web_root_only_login_and_db_upgrade(alice, sftp_server, sftp_root, wporg_pkgs, probe):
    wporg_pkgs.release = dict(DB_PLUGIN)
    wporg_pkgs.old_files = {**PLUGIN_FILES, "includes/install.php": OLD_DB_MARKER}
    h = _setup(alice, sftp_server, sftp_root, outer=False, extra_plugin={"includes/install.php": OLD_DB_MARKER,
                                                                         "backdoor.php": "<?php eval($_GET[1]);\n"})
    op = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.3").json()
    _backup(h)
    assert _approve(h, op["id"]).status_code == 200
    d = _execute(h, op["id"]).json()
    assert d["status"] == "awaiting_db_upgrade", (d["status_detail"], d["events"])
    assert d["status_detail"].startswith(remediation_ops.DB_UPGRADE_STATUS) and d["db_upgrade"] == "required"
    assert "HELLO_DB_VERSION" in d["status_detail"].upper()
    assert d["after"]["previous_kept"] is False and not (h["root"] / "hosting" / ".cyberwatch-quarantine").exists()
    assert not [n for n in os.listdir(h["plugin"].parent) if n.startswith(".hello-dolly")], "old copy removed"
    assert "backdoor.php" not in _tree(h["plugin"]) and "backdoor.php" in d["after"]["not_carried_over"]
    assert any(e["step"] == "staging" and e["status"] == "warning" for e in d["events"])
    # Not complete until the database upgrade is confirmed and the scan verifies it.
    run_dispatched()
    assert h["sess"].get(f"{h['app']}/operations/{op['id']}").json()["status"] == "awaiting_db_upgrade"
    r = h["sess"].post(f"{h['app']}/operations/{op['id']}/db-upgrade-done")
    assert r.status_code == 200 and r.json()["status"] == "verifying"
    run_dispatched()
    assert h["sess"].get(f"{h['app']}/operations/{op['id']}").json()["status"] == "resolved"
    # Rollback from the encrypted archive (no copy on the server).
    r = h["eng"].post(f"{h['ops']}/operations/{op['id']}/rollback")
    assert r.status_code == 200 and r.json()["status"] == "rolled_back", r.json()
    assert (h["plugin"] / "backdoor.php").exists() and "1.7.2" in (h["plugin"] / "hello.php").read_text()


def test_bad_packages_never_touch_the_site(site, wporg_pkgs):
    h = site
    _backup(h)
    original = _tree(h["plugin"])
    cases = [
        (_zip(NEW_PLUGIN, extra=[("hello-dolly/../../evil.php", "<?php")]), "traversal"),
        (_zip(NEW_PLUGIN, top="other-plugin"), "top folder"),
        (_zip({**NEW_PLUGIN, "hello.php": NEW_PLUGIN["hello.php"] + "// tampered\n"}), "checksum"),
        (b"not a zip", "not a valid zip"),
    ]
    link = zipfile.ZipInfo("hello-dolly/link")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    cases.append((_zip(NEW_PLUGIN, extra=[(link, "/etc/passwd")]), "link"))
    for body, why in cases:
        wporg_pkgs.zip_override = body
        op = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.3").json()
        assert _approve(h, op["id"]).status_code == 200
        d = _execute(h, op["id"]).json()
        assert d["status"] == "failed", (why, d)
        assert "Nothing on the website was changed" in d["status_detail"]
        assert _tree(h["plugin"]) == original, why
    with platform_session() as db:
        assert db.execute(select(AuditEvent).where(AuditEvent.action == "remediation.operation_failed")).first()


def test_failure_after_swap_rolls_back_automatically(site, monkeypatch):
    h = site
    _backup(h)
    original = _tree(h["plugin"])
    op = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.3").json()
    assert _approve(h, op["id"]).status_code == 200
    real = remediation_ops._manifest
    calls = {"n": 0}

    def flaky(w, top):
        calls["n"] += 1
        m = real(w, top)
        if calls["n"] == 2:  # the read-back after the swap
            m = {**m, "hello.php": "0" * 64}
        return m

    monkeypatch.setattr(remediation_ops, "_manifest", flaky)
    d = _execute(h, op["id"]).json()
    assert d["status"] == "rolled_back", d
    assert any(e["step"] == "auto_rollback" for e in d["events"])
    assert _tree(h["plugin"]) == original


def test_failed_rollback_flags_the_site_with_recovery_steps(site, monkeypatch):
    h = site
    _backup(h)
    op = _propose(h, kind="component_disable", product="wordpress-plugin", slug="hello-dolly").json()
    assert _approve(h, op["id"]).status_code == 200
    assert _execute(h, op["id"]).json()["status"] == "verifying"
    # Someone reinstalled the plugin meanwhile: the rollback refuses to overwrite and reports it, unverified.
    (h["plugin"]).mkdir()
    (h["plugin"] / "hello.php").write_text("<?php // reinstalled\n")
    d = h["sess"].post(f"{h['app']}/operations/{op['id']}/rollback").json()
    assert d["status"] == "rollback_failed"
    assert d["rollback"]["ok"] is False and len(d["rollback"]["recovery_steps"]) >= 3
    assert (h["plugin"] / "hello.php").read_text() == "<?php // reinstalled\n", "nothing overwritten"


# ------------------------------------------------------------------ D. disable / remove / quarantine / purge


def test_disable_remove_quarantine_and_purge(site, probe):
    h = site
    _backup(h)
    # Disable: moved outside the web root; restore puts it back.
    op = _propose(h, kind="component_disable", product="wordpress-plugin", slug="hello-dolly").json()
    assert _approve(h, op["id"]).status_code == 200
    d = _execute(h, op["id"]).json()
    assert d["status"] == "verifying" and not h["plugin"].exists()
    loc = d["after"]["moves"][0]["location"]
    assert loc.startswith("/hosting/.cyberwatch-quarantine/")
    run_dispatched()
    assert h["sess"].get(f"{h['app']}/operations/{op['id']}").json()["status"] == "resolved"
    d = h["sess"].post(f"{h['app']}/operations/{op['id']}/rollback").json()
    assert d["status"] == "rolled_back" and "Reactivate" in d["status_detail"] and h["plugin"].exists()
    run_dispatched()

    # Multiple files, then a folder (bulk), both quarantined outside the web root.
    up = h["web"] / "wp-content" / "uploads"
    files = [{"path": "wp-content/uploads/shell.php"}, {"path": "wp-content/uploads/x.php"}]
    fq = _propose(h, kind="file_quarantine", files=files).json()
    assert fq["risk"] == "medium" and fq["file_count"] == 2
    assert h["sess"].post(f"{h['app']}/operations/{fq['id']}/approve",
                          json={"confirm": True, "backup_acknowledged": True}).status_code == 200, "no hostname: medium"
    d = _execute(h, fq["id"]).json()
    assert d["status"] == "verifying" and not (up / "shell.php").exists() and not (up / "x.php").exists()
    folder = _propose(h, kind="folder_quarantine", folder="wp-content/uploads/evil").json()
    assert folder["risk"] == "high" and "Rollback" in " ".join(folder["proposal"]["rollback_plan"])
    assert _approve(h, folder["id"]).status_code == 200
    assert _execute(h, folder["id"]).json()["status"] == "verifying" and not (up / "evil").exists()
    run_dispatched()
    assert h["sess"].get(f"{h['app']}/operations/{fq['id']}").json()["status"] == "resolved"

    # The threat comes back: the next scan flags the operation.
    (up / "shell.php").write_text("<?php system($_GET['c']);\n")
    assert _scan(h["sess"], h["tid"], h["wid"]) == ["succeeded"]
    d = h["sess"].get(f"{h['app']}/operations/{fq['id']}").json()
    assert d["status"] == "threat_reappeared" and "shell.php" in d["status_detail"]

    # Purge the folder quarantine: needs the phrase; permanent; no rollback afterwards.
    pg = _propose(h, kind="purge", source_operation_id=folder["id"]).json()
    assert pg["risk"] == "critical" and pg["proposal"]["confirmation"]["phrase"] == remediation_ops.PURGE_PHRASE
    assert _approve(h, pg["id"]).json()["error"]["code"] == "confirmation_required"
    assert _approve(h, pg["id"], phrase=remediation_ops.PURGE_PHRASE).status_code == 200
    d = _execute(h, pg["id"]).json()
    assert d["status"] == "resolved", [e for e in d["events"] if e["status"] == "failed"]
    q = h["root"] / "hosting" / ".cyberwatch-quarantine"
    assert not [n for n in os.listdir(q) if folder["reference"] in n]
    src = h["sess"].get(f"{h['app']}/operations/{folder['id']}").json()
    assert src["can_roll_back"] is False and "permanently deleted" in src["rollback_unavailable_reason"]
    assert h["sess"].post(f"{h['app']}/operations/{folder['id']}/rollback").status_code == 422
    assert _propose(h, kind="purge", source_operation_id=folder["id"]).status_code == 422, "already purged"


def test_symlinks_are_never_followed(site):
    h = site
    _backup(h)
    os.symlink("/etc", h["plugin"] / "etc-link")
    op = _propose(h, kind="component_remove", product="wordpress-plugin", slug="hello-dolly").json()
    assert _approve(h, op["id"]).status_code == 200
    d = _execute(h, op["id"]).json()
    assert d["status"] == "failed" and "symbolic link" in d["status_detail"]
    assert h["plugin"].exists()


def test_stale_files_refuse_quarantine(site):
    h = site
    _backup(h)
    op = _propose(h, kind="file_quarantine", files=[{"path": "wp-content/uploads/shell.php"}]).json()
    assert h["sess"].post(f"{h['app']}/operations/{op['id']}/approve",
                          json={"confirm": True, "backup_acknowledged": True}).status_code == 200
    (h["web"] / "wp-content" / "uploads" / "shell.php").write_text("<?php // edited by the owner\n")
    d = _execute(h, op["id"]).json()
    assert d["status"] == "failed" and "changed since the scan" in d["status_detail"]
    assert (h["web"] / "wp-content" / "uploads" / "shell.php").exists()


def test_verification_reports_a_broken_site(site, probe):
    h = site
    _backup(h)
    op = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.3").json()
    assert _approve(h, op["id"]).status_code == 200
    assert _execute(h, op["id"]).json()["status"] == "verifying"
    probe["outcome"] = "down"
    run_dispatched()
    d = h["sess"].get(f"{h['app']}/operations/{op['id']}").json()
    assert d["status"] == "verification_failed" and d["can_roll_back"]
    assert any(c["label"] == "Website responds" and not c["ok"] for c in d["verification"]["checks"])


def test_ops_centre_lists_operations(site):
    h = site
    _propose(h, kind="file_quarantine", files=[{"path": "wp-content/uploads/shell.php"}])
    r = h["eng"].get("/api/v1/ops/remediation/operations").json()
    assert r["counts"]["awaiting_approval"] == 1 and r["items"][0]["kind"] == "file_quarantine"
    noc = _staff("noc-rm@trustdata.example.com", ["noc_monitor"])
    assert noc.get("/api/v1/ops/remediation/operations").status_code == 403


# ------------------------------------------------------------------ E. package validation units


def test_zip_validation_units(monkeypatch):
    ok = packages.validate_zip(_zip(NEW_PLUGIN), "hello-dolly")
    assert set(ok) == set(NEW_PLUGIN)
    with pytest.raises(packages.PackageError, match="traversal"):
        packages.validate_zip(_zip({}, extra=[("hello-dolly/a/../../x.php", "x")]), "hello-dolly")
    with pytest.raises(packages.PackageError, match="Unsafe path"):
        packages.validate_zip(_zip({}, extra=[("/abs.php", "x")]), "hello-dolly")
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("hello-dolly/bomb.txt", b"\0" * (8 << 20))
    with pytest.raises(packages.PackageError, match="zip bomb"):
        packages.validate_zip(bomb.getvalue(), "hello-dolly")
    monkeypatch.setattr(get_settings(), "remediation_max_files", 2)
    with pytest.raises(packages.PackageError, match="more than 2"):
        packages.validate_zip(_zip(NEW_PLUGIN), "hello-dolly")
    with pytest.raises(packages.PackageError):
        packages.package_url("wordpress-plugin", "../x", "1.0")
    assert packages.package_url("wordpress-plugin", "hello-dolly", "1.7.3") == \
        "https://downloads.wordpress.org/plugin/hello-dolly.1.7.3.zip"
    with pytest.raises(packages.PackageError):
        packages.package_url("wordpress-core", "wordpress", "6.8")
    # Database-upgrade detection never assumes every plugin needs one.
    old = {"a.php": b"<?php define('X_DB_VERSION', '1');"}
    assert packages.db_upgrade_need(old, {"a.php": b"<?php define('X_DB_VERSION', '2');"})[0] == "required"
    assert packages.db_upgrade_need(old, old)[0] == "not_detected"
    assert packages.db_upgrade_need({}, {"a.php": b"<?php dbDelta($sql);"})[0] == "possible"
    assert packages.db_upgrade_need({"a.php": b"<?php"}, {"a.php": b"<?php echo 1;"})[0] == "not_detected"


def test_csv_export_neutralises_formulas(site):
    h = site
    op = _propose(h, kind="file_quarantine", files=[{"path": "wp-content/uploads/shell.php"}]).json()
    with platform_session() as db:
        o = db.get(RemediationOperation, __import__("uuid").UUID(op["id"]))
        o.proposal = {**o.proposal, "operation": "=HYPERLINK(\"http://x\")"}
        db.commit()
    text = h["sess"].get(f"{h['app']}/operations/export.csv").text
    assert "'=HYPERLINK" in text


# ------------------------------------------------------------------ gap closure: notifications, filters, recovery


def _emails(subject_part: str) -> list:
    from app.models import Notification as NotificationDelivery

    with platform_session() as db:
        return [(n.recipient, n.subject) for n in db.execute(select(NotificationDelivery)).scalars()
                if subject_part in (n.subject or "")]


def test_approvers_are_notified_and_cancel_works(site, alice):
    h = site
    op = _propose(h, kind="file_quarantine", files=[{"path": "wp-content/uploads/shell.php"}]).json()
    sent = _emails("Approval needed")
    assert sent and all(op["reference"] in subj for _, subj in sent)
    assert "alice@alpha.example.com" in {r for r, _ in sent}
    r = h["sess"].post(f"{h['app']}/operations/{op['id']}/decision", json={"decision": "cancel"})
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    assert _execute(h, op["id"]).json()["error"]["code"] == "bad_state"
    assert any(e["step"] == "cancel" for e in r.json()["events"])


def test_quarantined_files_must_be_unreachable(site, probe):
    h = site
    _backup(h)
    op = _propose(h, kind="file_quarantine", files=[{"path": "wp-content/uploads/shell.php"}]).json()
    assert h["sess"].post(f"{h['app']}/operations/{op['id']}/approve",
                          json={"confirm": True, "backup_acknowledged": True}).status_code == 200
    assert _execute(h, op["id"]).json()["status"] == "verifying"
    probe["exposed"] = {"wp-content/uploads/shell.php"}  # e.g. a cache or CDN still serves it
    run_dispatched()
    d = h["sess"].get(f"{h['app']}/operations/{op['id']}").json()
    assert d["status"] == "verification_failed", d["verification"]
    chk = next(c for c in d["verification"]["checks"] if c["label"] == "Removed files not reachable from the web")
    assert not chk["ok"] and "shell.php" in chk["detail"]
    assert any(u.endswith("/wp-content/uploads/shell.php") for u in probe["requested"])
    assert _emails("Verification Failed")


def test_rollback_is_rechecked_after_the_next_scan(site, probe):
    h = site
    _backup(h)
    op = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.3").json()
    assert _approve(h, op["id"]).status_code == 200
    assert _execute(h, op["id"]).json()["status"] == "verifying"
    run_dispatched()
    d = h["sess"].post(f"{h['app']}/operations/{op['id']}/rollback").json()
    assert d["status"] == "rolled_back" and d["rollback"]["post_scan"] == "pending"
    probe["outcome"] = "down"
    run_dispatched()
    d = h["sess"].get(f"{h['app']}/operations/{op['id']}").json()
    assert d["status"] == "rolled_back" and d["rollback"]["post_scan"] == "done"
    checks = {c["label"]: c for c in d["rollback"]["post_checks"]}
    assert checks["Original version restored"]["ok"] and "1.7.2" in checks["Original version restored"]["detail"]
    assert not checks["Website responds"]["ok"] and d["rollback"]["attention"] and d["attention"]
    listing = h["sess"].get(f"{h['app']}/operations").json()
    assert listing["counts"]["needs_attention"] == 1 and listing["counts"]["websites_attention"] == 1
    assert listing["counts"]["rollbacks"] == 1
    assert _emails("needs attention after rollback")


def test_partial_rollback_is_reported(site):
    h = site
    _backup(h)
    files = [{"path": "wp-content/uploads/shell.php"}, {"path": "wp-content/uploads/x.php"}]
    op = _propose(h, kind="file_quarantine", files=files).json()
    assert h["sess"].post(f"{h['app']}/operations/{op['id']}/approve",
                          json={"confirm": True, "backup_acknowledged": True}).status_code == 200
    assert _execute(h, op["id"]).json()["status"] == "verifying"
    up = h["web"] / "wp-content" / "uploads"
    (up / "x.php").write_text("<?php // a new file the owner uploaded\n")
    d = h["sess"].post(f"{h['app']}/operations/{op['id']}/rollback").json()
    assert d["status"] == "rollback_failed" and "Partial rollback: 1 item(s)" in d["status_detail"]
    assert (up / "shell.php").exists() and (up / "x.php").read_text() == "<?php // a new file the owner uploaded\n"


def test_interrupted_operations_are_flagged_and_archives_pruned(site):
    import uuid as _uuid

    h = site
    _backup(h)
    op = _propose(h, kind="component_disable", product="wordpress-plugin", slug="hello-dolly").json()
    assert _approve(h, op["id"]).status_code == 200
    assert _execute(h, op["id"]).json()["status"] == "verifying"
    with platform_session() as db:
        o = db.get(RemediationOperation, _uuid.UUID(op["id"]))
        o.status, o.updated_at = "executing", utcnow() - timedelta(hours=1)
        db.commit()
        assert remediation_ops.recover_interrupted(db) == 1
        db.commit()
    d = h["sess"].get(f"{h['app']}/operations/{op['id']}").json()
    assert d["status"] == "interrupted" and d["can_roll_back"] and d["rollback"]["recovery_steps"]
    assert _emails("interrupted")
    d = h["sess"].post(f"{h['app']}/operations/{op['id']}/rollback").json()
    assert d["status"] == "rolled_back" and h["plugin"].exists()
    with platform_session() as db:
        o = db.get(RemediationOperation, _uuid.UUID(op["id"]))
        o.completed_at = utcnow() - timedelta(days=remediation_ops.ARCHIVE_DAYS + 1)
        o.status = "resolved"
        db.commit()
        from app.services.retention import run_retention

        assert run_retention(db)["remediation_archives"] == 1
        db.commit()
    d = h["sess"].get(f"{h['app']}/operations/{op['id']}").json()
    assert not d["can_roll_back"] and "deleted after" in d["rollback_unavailable_reason"]


def test_history_filters_auditor_and_rate_limit(site, monkeypatch):
    h = site
    upd = _propose(h, kind="plugin_update", slug="hello-dolly", target_version="1.7.3").json()
    fq = _propose(h, kind="file_quarantine", files=[{"path": "wp-content/uploads/shell.php"}]).json()
    get = lambda **p: [i["reference"] for i in h["sess"].get(f"{h['app']}/operations", params=p).json()["items"]]  # noqa: E731
    assert get(component="hello") == [upd["reference"]]
    assert get(severity="critical") == [upd["reference"]]
    assert get(kind="file_quarantine") == [fq["reference"]]
    assert set(get(date_from=(utcnow() - timedelta(hours=1)).isoformat())) == {upd["reference"], fq["reference"]}
    assert get(date_to=(utcnow() - timedelta(hours=1)).isoformat()) == []
    with platform_session() as db:
        eng_id = db.get(RemediationOperation, __import__("uuid").UUID(upd["id"])).requested_by
    assert len(get(user_id=str(eng_id))) == 2
    csv = h["sess"].get(f"{h['app']}/operations/export.csv", params={"kind": "plugin_update"}).text
    assert upd["reference"] in csv and fq["reference"] not in csv
    # Read-only auditors see the Remediation Centre; other staff without the service desk do not.
    auditor = _staff("auditor-rm@trustdata.example.com", ["auditor"])
    r = auditor.get("/api/v1/ops/remediation/operations", params={"tenant_id": str(h["tid"])})
    assert r.status_code == 200 and len(r.json()["items"]) == 2
    assert auditor.post(f"{h['ops']}/operations", json={"kind": "file_quarantine", "files": []}).status_code == 403
    billing = _staff("billing-rm@trustdata.example.com", ["billing_admin"])
    assert billing.get("/api/v1/ops/remediation/operations").status_code == 403
    # Proposals are rate limited per engineer.
    codes = [_propose(h, kind="file_quarantine", files=[{"path": "wp-content/uploads/x.php"}]).status_code
             for _ in range(31)]
    assert 429 in codes
