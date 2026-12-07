"""Phase 9 hardening and regression guards for the security intelligence platform (Phases 2-8):
row-level security on every tenant table, retention of the new history tables, health alerts for the new daily
jobs and sources, rate limits on costly actions, quarantine never through a symbolic link, and removal of a website
that has every kind of new data."""

from __future__ import annotations

import os
import uuid
from datetime import date, timedelta

from pydantic import SecretStr
from sqlalchemy import create_engine, select, text

from app.core.config import get_settings
from app.db.base import utcnow
from app.db.session import platform_session
from app.models import (
    CodeAnalysis,
    ComponentRelease,
    CveRecord,
    InvestigationCase,
    PersistenceFinding,
    RemediationPlan,
    SchedulerState,
    SecurityAttestation,
    SecurityScore,
    VulnerabilityFinding,
    Website,
)
from tests.conftest import OWNER_URL
from tests.test_remediation import hacked, wporg_files  # noqa: F401 - fixtures
from tests.test_remediation_plans import subfolder_site  # noqa: F401 - fixture
from tests.test_vendor import wp_site  # noqa: F401 - fixture

# Identity, billing and audit tables are platform-scoped by design (reached only through explicitly filtered queries
# in platform sessions). Every other table with a tenant_id must have forced row-level security and a policy.
NO_RLS_BY_DESIGN = {"api_tokens", "audit_events", "invitations", "managed_service_grants", "notifications",
                    "payment_disputes", "payment_refunds", "payments", "subscriptions", "tenant_memberships",
                    "webhook_events"}


def test_every_tenant_table_has_forced_row_level_security():
    engine = create_engine(OWNER_URL)
    with engine.connect() as conn:
        rows = conn.execute(text("""
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
                   (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind = 'r' AND EXISTS (
                SELECT 1 FROM information_schema.columns col
                WHERE col.table_schema = 'public' AND col.table_name = c.relname AND col.column_name = 'tenant_id')
        """)).all()
    engine.dispose()
    missing = [r[0] for r in rows if r[0] not in NO_RLS_BY_DESIGN and not (r[1] and r[2] and r[3])]
    assert missing == [], f"tenant tables without forced RLS and a policy: {missing}"
    for t in ("vulnerability_findings", "code_analyses", "persistence_findings", "security_scores",
              "security_attestations", "remediation_plans", "remediation_plan_steps", "investigation_cases"):
        assert t in {r[0] for r in rows}


def _tenant(alice):
    return alice[1]


def test_retention_of_security_history(alice):
    tid = _tenant(alice)
    now = utcnow()
    with platform_session() as db:
        w = Website(tenant_id=tid, name="R", url="https://r.example.com/", hostname="r.example.com")
        db.add(w)
        db.flush()
        common = {"tenant_id": tid, "website_id": w.id}
        db.add_all([
            SecurityScore(**common, day=date.today() - timedelta(days=500), score=50, grade="F", components=[],
                          cleaned_status="clean", secured_status="not_verified"),
            SecurityScore(**common, day=date.today() - timedelta(days=10), score=90, grade="A", components=[],
                          cleaned_status="clean", secured_status="not_verified"),
            PersistenceFinding(**common, check_key="mu_plugin", path="old.php", severity="low", title="t", detail="d",
                               evidence=[], status="resolved", resolved_at=now - timedelta(days=400)),
            PersistenceFinding(**common, check_key="mu_plugin", path="open.php", severity="low", title="t", detail="d",
                               evidence=[], status="open"),
            VulnerabilityFinding(**common, product="wordpress-plugin", root="", slug="x", source="wordfence",
                                 external_id="old", title="t", confidence="confirmed", patched_versions=[],
                                 references=[], status="remediated", remediated_at=now - timedelta(days=400),
                                 cve="CVE-2020-0001"),
            RemediationPlan(**common, status="cancelled", created_at=now - timedelta(days=300),
                            updated_at=now - timedelta(days=200), outcome={}),
            ComponentRelease(component_type="plugin", slug="long-gone", status="ok", fetched_at=now - timedelta(days=60)),
            CveRecord(cve_id="CVE-2020-0001", status="ok", fetched_at=now - timedelta(days=60)),
            CveRecord(cve_id="CVE-2020-0002", status="ok", fetched_at=now - timedelta(days=60)),
        ])
        db.commit()
        from app.services.retention import run_retention

        stats = run_retention(db)
        db.commit()
        assert stats["security_scores"] == 1 and stats["resolved_persistence_findings"] == 1
        assert stats["remediated_vulnerability_findings"] == 1 and stats["replaced_plans"] == 1
        assert stats["unused_component_releases"] == 1 and stats["unused_cve_records"] == 2
        assert [s.score for s in db.execute(select(SecurityScore)).scalars()] == [90]
        assert [f.path for f in db.execute(select(PersistenceFinding)).scalars()] == ["open.php"]


def test_health_flags_late_daily_jobs_missing_intel_and_half_configured_telegram(monkeypatch):
    from app.services.health import system_health

    s = get_settings()
    monkeypatch.setattr(s, "vuln_intel_enabled", True)
    monkeypatch.setattr(s, "wordfence_api_key", "wf-key")
    monkeypatch.setattr(s, "telegram_bot_token", SecretStr("1:x"))
    monkeypatch.setattr(s, "telegram_webhook_secret", None)
    with platform_session() as db:
        db.add(SchedulerState(name="vuln_intel_refresh", last_run_at=utcnow() - timedelta(days=2), last_result={}))
        db.add(SchedulerState(name="security_scores", last_run_at=utcnow() - timedelta(hours=3), last_result={}))
        db.commit()
        h = system_health(db)
    msgs = [a["message"] for a in h["alerts"]]
    assert any("daily vulnerability intelligence refresh has not run" in m for m in msgs)
    assert not any("daily security scores" in m for m in msgs), "ran 3 hours ago"
    assert any("Vulnerability information unavailable" in m for m in msgs)
    assert any("CW_TELEGRAM_WEBHOOK_SECRET" in m for m in msgs)
    assert h["vulnerability_intelligence"]["available"] is False


def test_costly_actions_are_rate_limited(alice):
    sess, tid = alice
    r = sess.post(f"/api/v1/tenants/{tid}/websites", json={"name": "L", "url": "https://l.example.com/"})
    wid = r.json()["id"]
    from app.vulnintel import service

    service.set_dispatcher(lambda w: None)
    try:
        codes = [sess.post(f"/api/v1/tenants/{tid}/websites/{wid}/vulnerabilities/refresh").status_code
                 for _ in range(11)]
    finally:
        service.set_dispatcher(None)
    assert codes[:10] == [202] * 10 and codes[10] == 429
    att = [sess.post(f"/api/v1/tenants/{tid}/websites/{wid}/attestations",
                     json={"kinds": ["wp_salts"], "confirm": True}).status_code for _ in range(21)]
    assert att[-1] == 429


def test_quarantine_never_goes_through_a_symbolic_link(subfolder_site):  # noqa: F811
    h = subfolder_site
    # Someone with access to the hosting folder points the quarantine folder back into the website.
    os.symlink(h["web"], h["root"] / "hosting" / ".cyberwatch-quarantine")
    base = f"/api/v1/ops/service-desk/{h['ticket']}/remediation-plan"
    plan = h["eng"].post(base).json()["plan"]
    step = next(s for s in plan["steps"] if s["path"] == "wp-content/uploads/shell.php")
    plan = h["eng"].post(f"{base}/steps/{step['id']}/run").json()["plan"]
    s = next(x for x in plan["steps"] if x["id"] == step["id"])
    assert s["status"] == "failed" and "not a plain folder" in s["error"]
    assert (h["web"] / "wp-content" / "uploads" / "shell.php").exists()
    assert not list(h["web"].glob("*.quarantined")), "nothing was moved into the website"


def test_website_with_security_intelligence_data_can_be_removed(hacked):  # noqa: F811
    h = hacked
    sess, tid, wid = h["sess"], h["tid"], h["wid"]
    # Plan, case, attestation and score on top of the scan's code analyses and persistence data.
    assert h["eng"].post(f"/api/v1/ops/service-desk/{h['ticket']}/remediation-plan").status_code == 200
    r = sess.post(f"/api/v1/tenants/{tid}/investigation-centre/cases", json={
        "member_ids": [e["id"] for e in sess.get(f"/api/v1/tenants/{tid}/investigation-centre/timeline").json()["items"][:2]],
        "title": "Case", "website_id": wid})
    assert r.status_code == 201, r.text
    case_id = r.json()["id"]
    assert sess.post(f"/api/v1/tenants/{tid}/websites/{wid}/attestations",
                     json={"kinds": ["wp_salts"], "confirm": True}).status_code == 201
    with platform_session() as db:
        assert db.execute(select(CodeAnalysis).where(CodeAnalysis.website_id == wid)).first() is not None
        assert db.execute(select(SecurityScore).where(SecurityScore.website_id == wid)).first() is not None
    r = sess.delete(f"/api/v1/tenants/{tid}/websites/{wid}")
    assert r.status_code == 200, r.text
    with platform_session() as db:
        for model in (CodeAnalysis, SecurityScore, SecurityAttestation, RemediationPlan, PersistenceFinding):
            assert db.execute(select(model).where(model.website_id == wid)).first() is None, model.__name__
        case = db.get(InvestigationCase, uuid.UUID(case_id))
        assert case is not None and case.website_id is None, "cases are the customer's records; they stay"
