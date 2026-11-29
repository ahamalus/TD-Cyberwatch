"""Security dashboard (fleet) and website security profile.

* :func:`fleet`: the organisation's security posture across all websites: average score and grades, websites ranked
  from weakest to strongest, malware/secured status counts, open vulnerabilities, risky files and ways back in,
  open plans and cases, the 30-day trend of the average score, and the most important actions across sites.
* :func:`website_profile`: everything about one website's security on one page (printable): score and history,
  cleaned/secured checks, software, threats, ways back in, incidents, remediation plan, cases, monitoring coverage,
  recent activity, and a prioritised list of what to do next.
* :func:`recommendations`: the "what to do next" list, each item with a priority, the reason, whether CyberWatch
  can do it, and where in the app to act.

Scores come from the daily records (``security_scores``); a website without a record today is computed live.
"""

from __future__ import annotations

import uuid
from collections import Counter, defaultdict
from datetime import date, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import (
    FileInventoryItem,
    Incident,
    InvestigationCase,
    MonitoringConfig,
    PersistenceFinding,
    RemediationPlan,
    SecurityScore,
    SoftwareInstall,
    VulnerabilityFinding,
    Website,
)
from app.models.incidents import OPEN_STATUSES, SEVERITIES
from app.security import posture

GRADES = ("A", "B", "C", "D", "F")
FLEET_RECOMMENDATION_SITES = 10
PRIORITY = {"urgent": 0, "high": 1, "medium": 2, "low": 3}


def latest_scores(db: Session, tenant_id: uuid.UUID) -> dict[uuid.UUID, dict[str, Any]]:
    rows = db.execute(select(SecurityScore).where(SecurityScore.tenant_id == tenant_id,
                                                  SecurityScore.day >= date.today() - timedelta(days=8))
                      .order_by(SecurityScore.website_id, SecurityScore.day)).scalars().all()
    out: dict[uuid.UUID, dict[str, Any]] = {}
    week: dict[uuid.UUID, int | None] = {}
    for r in rows:
        if r.day <= date.today() - timedelta(days=7):
            week[r.website_id] = r.score
        out[r.website_id] = {"score": r.score, "grade": r.grade, "cleaned": r.cleaned_status,
                             "secured": r.secured_status, "day": r.day, "components": r.components}
    for wid, v in out.items():
        prev = week.get(wid)
        v["trend_7d"] = None if prev is None or v["score"] is None else v["score"] - prev
    return out


def _site_score(db: Session, w: Website, cached: dict[uuid.UUID, dict[str, Any]]) -> dict[str, Any]:
    c = cached.get(w.id)
    # Scores are recorded after every scan and daily; yesterday's record is recent enough for the dashboard (which
    # refreshes every minute). Websites with no recent record are computed live.
    if c is not None and c["day"] >= date.today() - timedelta(days=1):
        return c
    r = posture.compute(db, w)
    return {"score": r["score"], "grade": r["grade"], "cleaned": r["cleaned"]["status"],
            "secured": r["secured"]["status"], "day": date.today(), "components": r["components"],
            "trend_7d": (c or {}).get("trend_7d")}


def fleet(db: Session, tenant_id: uuid.UUID) -> dict[str, Any]:
    websites = db.execute(select(Website).where(Website.tenant_id == tenant_id)).scalars().all()
    cached = latest_scores(db, tenant_id)
    sites = []
    for w in websites:
        s = _site_score(db, w, cached)
        sites.append({"id": str(w.id), "name": w.name, "hostname": w.hostname, "score": s["score"], "grade": s["grade"],
                      "trend_7d": s.get("trend_7d"), "cleaned": s["cleaned"], "secured": s["secured"],
                      "cleaned_label": posture.CLEANED_LABELS.get(s["cleaned"], s["cleaned"]),
                      "top_issue": next((c["label"] for c in sorted(s["components"], key=lambda c: -c["deduction"])
                                         if c["deduction"]), None)})
    scored = [s["score"] for s in sites if s["score"] is not None]
    sites.sort(key=lambda s: (s["score"] is None, s["score"] if s["score"] is not None else 101, s["name"]))
    # Trend: average of each day's recorded scores over 30 days.
    since = date.today() - timedelta(days=29)
    trend = [{"day": d, "score": round(float(avg))} for d, avg in db.execute(
        select(SecurityScore.day, func.avg(SecurityScore.score)).where(
            SecurityScore.tenant_id == tenant_id, SecurityScore.day >= since, SecurityScore.score.is_not(None))
        .group_by(SecurityScore.day).order_by(SecurityScore.day)).all()]
    tiers = dict(db.execute(select(FileInventoryItem.threat_tier, func.count()).where(
        FileInventoryItem.tenant_id == tenant_id, FileInventoryItem.state == "present",
        FileInventoryItem.threat_tier.is_not(None)).group_by(FileInventoryItem.threat_tier)).all())
    classes = dict(db.execute(select(SoftwareInstall.classification, func.count()).where(
        SoftwareInstall.tenant_id == tenant_id).group_by(SoftwareInstall.classification)).all())
    recs: list[dict[str, Any]] = []
    by_id = {str(w.id): w for w in websites}
    # The dashboard refreshes every minute: recommendations only for the weakest websites (where they matter).
    for s in sites[:FLEET_RECOMMENDATION_SITES]:
        w = by_id[s["id"]]
        for r in recommendations(db, w, limit=3):
            recs.append(r | {"website_id": str(w.id), "website": w.name})
    recs.sort(key=lambda r: (PRIORITY[r["priority"]], r["website"]))
    return {
        "average_score": round(sum(scored) / len(scored)) if scored else None,
        "average_grade": posture.grade_of(round(sum(scored) / len(scored))) if scored else None,
        "grades": {g: sum(1 for s in sites if s["grade"] == g) for g in GRADES},
        "unscored": sum(1 for s in sites if s["score"] is None),
        "cleaned": dict(Counter(s["cleaned"] for s in sites)),
        "secured": dict(Counter(s["secured"] for s in sites)),
        "websites": sites,
        "trend": trend,
        "risky_files": {t: tiers.get(t, 0) for t in ("confirmed", "likely", "suspicious", "low")},
        "software": {k: classes.get(k, 0) for k in ("confirmed_vulnerable", "potentially_vulnerable", "unsupported",
                                                     "outdated", "unavailable")},
        "open_vulnerabilities": db.execute(select(func.count()).select_from(VulnerabilityFinding).where(
            VulnerabilityFinding.tenant_id == tenant_id, VulnerabilityFinding.status == "open")).scalar_one(),
        "open_persistence": db.execute(select(func.count()).select_from(PersistenceFinding).where(
            PersistenceFinding.tenant_id == tenant_id, PersistenceFinding.status == "open",
            PersistenceFinding.severity != "low")).scalar_one(),
        "open_plans": db.execute(select(func.count()).select_from(RemediationPlan).where(
            RemediationPlan.tenant_id == tenant_id,
            RemediationPlan.status.in_(["draft", "in_progress", "verifying", "needs_attention"]))).scalar_one(),
        "open_cases": db.execute(select(func.count()).select_from(InvestigationCase).where(
            InvestigationCase.tenant_id == tenant_id, InvestigationCase.status == "open")).scalar_one(),
        "recommendations": recs[:8],
    }


# ---------------------------------------------------------------- recommendations


def recommendations(db: Session, w: Website, limit: int = 10) -> list[dict[str, Any]]:
    """What to do next for one website, most important first."""
    base = f"websites/{w.id}"
    out: list[dict[str, Any]] = []

    def add(priority: str, title: str, why: str, can_fix: str, target: str) -> None:
        out.append({"priority": priority, "title": title, "why": why, "cyberwatch_can_fix": can_fix, "target": target})

    tiers = dict(db.execute(select(FileInventoryItem.threat_tier, func.count()).where(
        FileInventoryItem.website_id == w.id, FileInventoryItem.state == "present",
        FileInventoryItem.threat_tier.is_not(None)).group_by(FileInventoryItem.threat_tier)).all())
    bad = tiers.get("confirmed", 0) + tiers.get("likely", 0)
    if bad:
        add("urgent", f"Remove malicious code from {bad} file(s)",
            "Attackers can use it to steal data, spread malware and get the site blacklisted.", "yes",
            f"{base}?tab=threats")
    pf = db.execute(select(PersistenceFinding.severity, func.count()).where(
        PersistenceFinding.website_id == w.id, PersistenceFinding.status == "open",
        PersistenceFinding.severity.in_(["critical", "high", "medium"])).group_by(PersistenceFinding.severity)).all()
    n_pf = sum(c for _, c in pf)
    if n_pf:
        add("urgent" if any(s in ("critical", "high") for s, _ in pf) else "high",
            f"Close {n_pf} way(s) back in", "Until they are closed, a cleaned site can be re-infected.", "partly",
            f"{base}?tab=threats")
    classes = Counter(c for (c,) in db.execute(select(SoftwareInstall.classification).where(
        SoftwareInstall.website_id == w.id)).all())
    if classes.get("confirmed_vulnerable"):
        add("urgent", f"Update {classes['confirmed_vulnerable']} component(s) with known vulnerabilities",
            "Known vulnerabilities are how most WordPress sites are broken into.", "no", f"{base}?tab=software")
    if classes.get("unsupported"):
        add("high", f"Replace {classes['unsupported']} unsupported plugin(s) or theme(s)",
            "They no longer receive security fixes.", "no", f"{base}?tab=software")
    if classes.get("potentially_vulnerable"):
        add("high", f"Check {classes['potentially_vulnerable']} possibly vulnerable component(s)",
            "Known vulnerabilities exist but the installed version could not be compared.", "no", f"{base}?tab=software")
    if classes.get("outdated"):
        add("medium", f"Update {classes['outdated']} outdated component(s)",
            "Updates often contain security fixes.", "no", f"{base}?tab=software")
    sev = dict(db.execute(select(Incident.severity, func.count()).where(
        Incident.website_id == w.id, Incident.status.in_(OPEN_STATUSES)).group_by(Incident.severity)).all())
    if sev.get("critical") or sev.get("high"):
        add("high", f"Review {sev.get('critical', 0) + sev.get('high', 0)} open high-priority incident(s)",
            "Each explains what was found and how to fix it.", "partly", "incidents?open=1")
    if w.last_tls_status in ("expired", "invalid"):
        add("urgent", "Fix the website's security certificate", "Browsers warn visitors away from the site.", "no",
            f"{base}?tab=availability")
    elif w.last_tls_status == "expiring":
        add("medium", "Renew the security certificate soon", "It expires shortly.", "no", f"{base}?tab=availability")
    if w.last_availability_status == "down":
        add("urgent", "Bring the website back online", "Visitors cannot reach it.", "no", f"{base}?tab=availability")
    compromise_at = posture._compromise_at(db, w)
    sec = posture.secured_status(db, w, posture.cleaned_status(db, w, compromise_at), compromise_at)
    if any(c["key"] in ("credentials", "entry_point") and c["status"] == "missing" for c in sec["checks"]):
        add("high", "Confirm passwords were changed and the way in was found",
            "After a compromise the site is not secure until this is done.", "partly", base)
    cfg = db.execute(select(MonitoringConfig).where(MonitoringConfig.website_id == w.id)).scalar_one_or_none()
    if w.hosting_account_id is None:
        add("medium", "Connect the website's hosting", "Without it CyberWatch cannot check files for malware.",
            "no", "hosting/new")
    elif cfg is not None and not cfg.file_scan_enabled:
        add("medium", "Turn on scheduled file scans", "Malware and changes are only found when files are scanned.",
            "no", f"{base}?tab=monitoring")
    out.sort(key=lambda r: PRIORITY[r["priority"]])
    return out[:limit]


# ---------------------------------------------------------------- website profile


def website_profile(db: Session, w: Website) -> dict[str, Any]:
    from app.analysis.service import website_report as threats_report
    from app.models import HostingAccount
    from app.services.coverage import website_coverage
    from app.services.investigation_centre import timeline
    from app.services.remediation_plans import plan_dict
    from app.vulnintel.service import website_report as software_report

    sec = posture.report(db, w)
    sw = software_report(db, w)
    th = threats_report(db, w)
    cfg = db.execute(select(MonitoringConfig).where(MonitoringConfig.website_id == w.id)).scalar_one_or_none()
    cov = website_coverage(db, w, cfg)
    core = next((c for c in sw["components"] if c["type"] == "core"), None)
    incidents = db.execute(select(Incident).where(Incident.website_id == w.id, Incident.status.in_(OPEN_STATUSES))
                           .order_by(Incident.last_observed_at.desc())).scalars().all()
    by_sev: dict[str, int] = defaultdict(int)
    for i in incidents:
        by_sev[i.severity] += 1
    plan = db.execute(select(RemediationPlan).where(RemediationPlan.website_id == w.id,
                                                    RemediationPlan.status != "cancelled")
                      .order_by(RemediationPlan.created_at.desc()).limit(1)).scalar_one_or_none()
    cases = db.execute(select(InvestigationCase).where(InvestigationCase.website_id == w.id)
                       .order_by(InvestigationCase.updated_at.desc()).limit(5)).scalars().all()
    account = db.get(HostingAccount, w.hosting_account_id) if w.hosting_account_id else None
    return {
        "website": {"id": str(w.id), "name": w.name, "url": w.url, "hostname": w.hostname,
                    "environment": w.environment, "hosting": account.name if account else None,
                    "platform": f"WordPress {core['version']}" if core and core.get("version") else (
                        "WordPress" if core else (w.technology or None)),
                    "verification": w.verification_status, "last_scan_at": w.last_successful_scan_at,
                    "baseline_at": w.baseline_approved_at},
        "security": {k: sec[k] for k in ("score", "grade", "reason", "components", "cleaned", "secured", "history",
                                         "trend_7d", "executive_summary", "technical_summary")},
        "recommendations": recommendations(db, w),
        "software": {"summary": sw["summary"], "vulnerability_data": sw["vulnerability_data"], "notes": sw["notes"],
                     "issues": [c for c in sw["components"] if c["classification"] in (
                         "confirmed_vulnerable", "potentially_vulnerable", "unsupported", "outdated")][:15],
                     "total": len(sw["components"]),
                     "open_findings": [f for f in sw["findings"] if f["status"] == "open"][:15]},
        "threats": {"summary": th["summary"], "files": [{k: f[k] for k in ("path", "tier", "tier_label", "risk_score",
                                                                          "risk_level")}
                                                         | {"summary": (f["analysis"] or {}).get("summary")}
                                                         for f in th["files"][:15]],
                    "persistence_checks": th["persistence"]["checks"],
                    "open_persistence": [f for f in th["persistence"]["findings"] if f["status"] == "open"][:15]},
        "incidents": {"open_by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES}, "open_total": len(incidents),
                      "recent": [{"id": str(i.id), "reference": i.reference, "title": i.title, "severity": i.severity,
                                  "status": i.status, "last_observed_at": i.last_observed_at} for i in incidents[:8]]},
        "remediation": plan_dict(db, plan, customer=True) if plan else None,
        "cases": [{"id": str(c.id), "reference": c.reference, "title": c.title, "status": c.status,
                   "updated_at": c.updated_at} for c in cases],
        "coverage": {"overall": cov["overall"], "checks": cov["checks"], "reasons": cov["reasons"]},
        "availability": {"status": w.last_availability_status, "checked_at": w.last_availability_at,
                         "tls": w.last_tls_status, "tls_expires_at": w.tls_expires_at},
        "activity": timeline(db, w.tenant_id, w.id, None, 30)[:12],
    }
