"""Website security posture: cleaned vs secured statuses and the 0-100 security score with daily history.

**Cleaned** (malware): no active malware or unauthorised code remains, confirmed by a recent scan.
``infected`` | ``needs_review`` | ``awaiting_rescan`` (a fix was made after the last scan) | ``not_verified`` (no
recent scan) | ``clean`` | ``cleaned`` (clean again after a compromise).

**Secured**: the likely ways back in are also closed (plan section 3). Each reinfection check is ``pass``,
``fail``, ``missing`` (needs a person's attestation), ``not_checked`` (needs access CyberWatch does not have),
``pending`` (no scan yet) or ``not_applicable``. Overall: ``secured`` only when every check passes;
``not_verified`` when nothing fails but something could not be checked ("Secured: not verified - cron jobs ...
not checked"); otherwise ``not_secured``. "Clean and secured" is never shown unless both hold.

**Score**: starts at 100; documented deductions per category (each capped) for active malware, persistence
findings, vulnerable/unsupported/outdated software, open incidents not already counted, availability, TLS and an
unfinished post-compromise clean-up. Grade A >= 90, B >= 80, C >= 70, D >= 60, F below. A website never scanned
has no score (not 100). The score is recorded once per day per website (the day's latest value) for the history.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.analysis.persistence import CHECKS as PERSISTENCE_CHECKS
from app.core.logging import get_logger
from app.db.base import utcnow
from app.models import (
    CveRecord,
    FileInventoryItem,
    Incident,
    Investigation,
    PersistenceFinding,
    RemediationAction,
    SecurityAttestation,
    SecurityScore,
    SoftwareInstall,
    VulnerabilityFinding,
    Website,
)
from app.models.incidents import OPEN_STATUSES
from app.models.security import ATTESTATION_KINDS, CREDENTIAL_KINDS

log = get_logger("security_posture")

COMPROMISE_WINDOW = timedelta(days=180)
SCAN_FRESH = timedelta(days=8)
MALWARE_SOURCES = ("clamav", "yara", "code_risk")
COMPROMISE_RULES = ("log:flagged_file_accessed", "log:login_bruteforce_success", "log:php_upload_executed",
                    "wordpress_core_modified", "wordpress_core_unexpected_file")
# Categories counted by their own component; open incidents from these sources are not counted twice.
COUNTED_ELSEWHERE = MALWARE_SOURCES + ("persistence_check", "availability_check", "tls_check")

CLEANED_LABELS = {"infected": "Infected", "needs_review": "Needs review", "awaiting_rescan": "Awaiting confirmation scan",
                  "not_verified": "Not verified (no recent scan)", "clean": "Clean", "cleaned": "Cleaned"}


def grade_of(score: int | None) -> str | None:
    if score is None:
        return None
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"


def _compromise_at(db: Session, website: Website):
    """When the site was last compromised (latest real malware/persistence/break-in finding in 180 days)."""
    since = utcnow() - COMPROMISE_WINDOW
    q = select(func.max(Incident.first_detected_at)).where(
        Incident.website_id == website.id, Incident.is_false_positive.is_(False), Incident.first_detected_at >= since,
        Incident.severity.in_(["critical", "high"]),
        (Incident.detection_source.in_(MALWARE_SOURCES + ("persistence_check",))) | Incident.rule_key.in_(COMPROMISE_RULES))
    return db.execute(q).scalar_one_or_none()


def cleaned_status(db: Session, website: Website, compromise_at=None) -> dict[str, Any]:
    tiers = dict(db.execute(select(FileInventoryItem.threat_tier, func.count()).where(
        FileInventoryItem.website_id == website.id, FileInventoryItem.state == "present",
        FileInventoryItem.threat_tier.is_not(None)).group_by(FileInventoryItem.threat_tier)).all())
    open_malware = dict(db.execute(select(Incident.severity, func.count()).where(
        Incident.website_id == website.id, Incident.status.in_(OPEN_STATUSES),
        Incident.detection_source.in_(MALWARE_SOURCES)).group_by(Incident.severity)).all())
    active = tiers.get("confirmed", 0) + tiers.get("likely", 0)
    serious_open = open_malware.get("critical", 0) + open_malware.get("high", 0)
    last = website.last_successful_scan_at
    if active or serious_open:
        status = "infected"
        detail = (f"{active} file(s) with malicious code" if active else "") + (
            ("; " if active and serious_open else "") + f"{serious_open} open malware incident(s)" if serious_open else "")
    elif tiers.get("suspicious") or open_malware:
        status, detail = "needs_review", (f"{tiers.get('suspicious', 0)} suspicious file(s) and "
                                          f"{sum(open_malware.values())} open malware incident(s) need review.")
    elif last is None or last < utcnow() - SCAN_FRESH:
        status, detail = "not_verified", ("No file scan yet." if last is None else
                                          f"The last successful scan was {last:%d %b %Y}; a recent scan is needed.")
    elif db.execute(select(func.count()).select_from(RemediationAction).where(
            RemediationAction.website_id == website.id, RemediationAction.status == "done",
            RemediationAction.performed_at > last)).scalar_one():
        status, detail = "awaiting_rescan", "Files were fixed after the last scan; a new scan confirms the result."
    else:
        status = "cleaned" if compromise_at else "clean"
        detail = (f"No active malware or risky code found by the scan of {last:%d %b %Y %H:%M} UTC."
                  + (" The site was compromised recently; see Secured for the ways back in." if compromise_at else ""))
    return {"status": status, "label": CLEANED_LABELS[status], "detail": detail}


def secured_status(db: Session, website: Website, cleaned: dict[str, Any], compromise_at=None) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(key: str, label: str, status: str, detail: str) -> None:
        checks.append({"key": key, "label": label, "status": status, "detail": detail})

    scanned = website.last_successful_scan_at is not None
    add("malware", "No active malware", "pending" if cleaned["status"] == "not_verified" and not scanned else
        "pass" if cleaned["status"] in ("clean", "cleaned") else "pending" if cleaned["status"] in (
            "awaiting_rescan", "not_verified") else "fail", cleaned["detail"])

    installs = db.execute(select(SoftwareInstall.classification, SoftwareInstall.vuln_info, SoftwareInstall.name,
                                 SoftwareInstall.slug).where(SoftwareInstall.website_id == website.id)).all()
    bad = [i for i in installs if i.classification in ("confirmed_vulnerable", "potentially_vulnerable", "unsupported",
                                                       "outdated")]
    if not installs:
        add("software", "No vulnerable or outdated software", "pending" if not scanned else "not_applicable",
            "No WordPress core, plugins or themes detected." if scanned else "Detected with the first file scan.")
    elif bad:
        add("software", "No vulnerable or outdated software", "fail",
            f"{len(bad)} component(s) vulnerable, unsupported or outdated: "
            + ", ".join(sorted({i.name or i.slug for i in bad}))[:300] + ".")
    elif any(i.vuln_info != "available" for i in installs):
        add("software", "No vulnerable or outdated software", "not_checked",
            "Vulnerability information is unavailable (see Software & vulnerabilities).")
    else:
        add("software", "No vulnerable or outdated software", "pass", "All detected components are current with no "
                                                                      "known vulnerabilities.")

    pf = db.execute(select(PersistenceFinding.severity, func.count()).where(
        PersistenceFinding.website_id == website.id, PersistenceFinding.status == "open",
        PersistenceFinding.severity.in_(["medium", "high", "critical"])).group_by(PersistenceFinding.severity)).all()
    n = sum(c for _, c in pf)
    add("persistence", "No persistence in files", "pending" if not scanned else "fail" if n else "pass",
        "Checked with the first file scan." if not scanned else
        f"{n} open finding(s) (see Threats & persistence)." if n else
        "No auto-prepend files, PHP handlers, rogue redirects, wp-config includes or unknown must-use plugins.")
    for c in PERSISTENCE_CHECKS:
        if c.get("blocked"):
            add(c["key"], c["label"], "not_checked", c["blocked"])

    atts = {}
    for a in db.execute(select(SecurityAttestation).where(SecurityAttestation.website_id == website.id)
                        .order_by(SecurityAttestation.attested_at)).scalars():
        atts[a.kind] = a  # latest per kind
    if compromise_at:
        missing = [k for k in CREDENTIAL_KINDS if k not in atts or atts[k].attested_at < compromise_at]
        add("credentials", "Passwords and keys changed after the compromise", "missing" if missing else "pass",
            ("Not yet confirmed: " + "; ".join(ATTESTATION_KINDS[k] for k in missing) + ".") if missing else
            "All confirmed after the compromise of " + f"{compromise_at:%d %b %Y}.")
        inv = db.execute(select(func.count()).select_from(Investigation).where(
            Investigation.website_id == website.id, Investigation.status == "done",
            Investigation.finished_at >= compromise_at)).scalar_one()
        ep = atts.get("entry_point")
        ok = inv or (ep and ep.attested_at >= compromise_at)
        add("entry_point", "Entry point identified", "pass" if ok else "missing",
            ("An entry-point investigation was completed." if inv else "Confirmed by " + ep.attester_role + ".")
            if ok else "Run an entry-point investigation (service desk) or confirm how the attacker got in.")
    else:
        add("credentials", "Passwords and keys changed after a compromise", "not_applicable",
            "No compromise recorded in the last 180 days.")
        add("entry_point", "Entry point identified", "not_applicable", "No compromise recorded in the last 180 days.")

    states = {c["status"] for c in checks}
    not_checked = [c["label"].lower() for c in checks if c["status"] == "not_checked"]
    if states & {"fail", "missing"}:
        status = "not_secured"
        failing = [c["label"] for c in checks if c["status"] in ("fail", "missing")]
        label = "Not secured: " + "; ".join(failing)
    elif "pending" in states:
        status, label = "not_verified", "Not verified yet: waiting for a scan"
    elif not_checked:
        status, label = "not_verified", "Secured: not verified - " + ", ".join(not_checked) + " not checked"
    else:
        status, label = "secured", "Secured"
    return {"status": status, "label": label[:400], "checks": checks,
            "compromise_at": compromise_at, "attestations": [{
                "kind": k, "label": ATTESTATION_KINDS.get(k, k), "attested_at": a.attested_at,
                "attester_role": a.attester_role, "note": a.note} for k, a in atts.items()]}


# ---------------------------------------------------------------- score


def _component(key: str, label: str, deduction: float, cap: int, items: list[str], detail: str) -> dict[str, Any]:
    d = int(round(min(deduction, cap)))
    return {"key": key, "label": label, "deduction": d, "cap": cap, "items": items[:10], "detail": detail}


def compute(db: Session, website: Website) -> dict[str, Any]:
    compromise_at = _compromise_at(db, website)
    cleaned = cleaned_status(db, website, compromise_at)
    secured = secured_status(db, website, cleaned, compromise_at)
    if website.last_successful_scan_at is None and website.last_availability_at is None:
        return {"score": None, "grade": None, "components": [], "cleaned": cleaned, "secured": secured,
                "reason": "Not enough data yet: run a file scan or an availability check."}
    comps = []
    files = db.execute(select(FileInventoryItem.path, FileInventoryItem.threat_tier).where(
        FileInventoryItem.website_id == website.id, FileInventoryItem.state == "present",
        FileInventoryItem.threat_tier.in_(["confirmed", "likely", "suspicious"]))).all()
    w = {"confirmed": 40, "likely": 25, "suspicious": 8}
    tiered = {p for p, _ in files}
    # Open serious malware incidents about files that have no tier (e.g. no longer in the inventory, or found by
    # another engine): an infected site must never keep a high score.
    loose = []
    for title, res in db.execute(select(Incident.title, Incident.affected_resources).where(
            Incident.website_id == website.id, Incident.status.in_(OPEN_STATUSES),
            Incident.detection_source.in_(MALWARE_SOURCES), Incident.severity.in_(["critical", "high"]))).all():
        paths = {r.get("path") for r in res or [] if isinstance(r, dict) and r.get("path")}
        if not paths & tiered:
            loose.append(title)
    comps.append(_component("malware", "Malicious or risky code", sum(w[t] for _, t in files) + 25 * len(loose), 60,
                            [f"{p} ({t})" for p, t in files] + loose[:5],
                            f"{len(files)} file(s) with findings" + (f", {len(loose)} open malware incident(s)"
                                                                     if loose else "")))
    pf = db.execute(select(PersistenceFinding.title, PersistenceFinding.path, PersistenceFinding.severity).where(
        PersistenceFinding.website_id == website.id, PersistenceFinding.status == "open")).all()
    w = {"critical": 20, "high": 12, "medium": 5, "low": 0}
    comps.append(_component("persistence", "Ways back in", sum(w.get(s, 0) for _, _, s in pf), 50,
                            [f"{t}: {p}" for t, p, s in pf if w.get(s)], f"{len(pf)} open finding(s)"))
    sw = db.execute(select(SoftwareInstall.name, SoftwareInstall.slug, SoftwareInstall.classification).where(
        SoftwareInstall.website_id == website.id)).all()
    w = {"confirmed_vulnerable": 15, "potentially_vulnerable": 5, "unsupported": 8, "outdated": 2}
    kev = db.execute(select(func.count()).select_from(VulnerabilityFinding).join(
        CveRecord, CveRecord.cve_id == VulnerabilityFinding.cve).where(
        VulnerabilityFinding.website_id == website.id, VulnerabilityFinding.status == "open",
        CveRecord.kev.is_(True))).scalar_one()
    comps.append(_component("software", "Vulnerable or outdated software",
                            sum(w.get(c or "", 0) for _, _, c in sw) + 10 * kev, 45,
                            [f"{n or s} ({(c or '').replace('_', ' ')})" for n, s, c in sw if w.get(c or "")]
                            + ([f"{kev} vulnerability(ies) known to be exploited"] if kev else []),
                            f"{sum(1 for *_, c in sw if w.get(c or ''))} component(s) need attention"))
    inc = db.execute(select(Incident.title, Incident.severity).where(
        Incident.website_id == website.id, Incident.status.in_(OPEN_STATUSES),
        Incident.detection_source.not_in(COUNTED_ELSEWHERE))).all()
    w = {"critical": 15, "high": 8, "medium": 3, "low": 1, "informational": 0}
    comps.append(_component("incidents", "Other open incidents", sum(w[s] for _, s in inc), 40,
                            [t for t, s in inc if w[s]], f"{len(inc)} open incident(s)"))
    avail = 10 if website.last_availability_status == "down" else 0
    tls = {"invalid": 15, "expired": 15, "expiring": 5}.get(website.last_tls_status or "", 0)
    comps.append(_component("availability", "Availability and certificate", avail + tls, 25,
                            (["Website down"] if avail else []) + ([f"Certificate {website.last_tls_status}"] if tls
                                                                   else []), "Reachability and HTTPS"))
    cleanup = 10 if compromise_at and secured["status"] == "not_secured" else 0
    comps.append(_component("cleanup", "Clean-up after a compromise", cleanup, 10,
                            [c["label"] for c in secured["checks"] if c["status"] in ("fail", "missing")] if cleanup
                            else [], "Ways back in still open after a compromise" if cleanup else "Not applicable"))
    score = max(0, 100 - sum(c["deduction"] for c in comps))
    return {"score": score, "grade": grade_of(score), "components": comps, "cleaned": cleaned, "secured": secured,
            "reason": None}


SCORE_DROP_POINTS = 10


def record(db: Session, website: Website) -> dict[str, Any]:
    """Compute and store today's score (the day's latest computation wins). A fall of ``SCORE_DROP_POINTS`` or more
    since the last earlier record raises a ``score_drop`` alert (once per website per day)."""
    r = compute(db, website)
    prev = db.execute(select(SecurityScore).where(SecurityScore.website_id == website.id,
                                                  SecurityScore.day < utcnow().date(),
                                                  SecurityScore.score.is_not(None))
                      .order_by(SecurityScore.day.desc()).limit(1)).scalar_one_or_none()
    if prev is not None and r["score"] is not None and prev.score - r["score"] >= SCORE_DROP_POINTS:
        _alert_score_drop(db, website, prev, r)
    values = {"score": r["score"], "grade": r["grade"], "components": r["components"],
              "cleaned_status": r["cleaned"]["status"], "secured_status": r["secured"]["status"],
              "computed_at": utcnow()}
    stmt = pg_insert(SecurityScore).values(tenant_id=website.tenant_id, website_id=website.id, day=utcnow().date(),
                                           **values)
    db.execute(stmt.on_conflict_do_update(constraint="uq_security_score_day", set_=values))
    return r


def _alert_score_drop(db: Session, website: Website, prev: SecurityScore, r: dict[str, Any]) -> None:
    from app.core.config import get_settings
    from app.security.profile import recommendations
    from app.services.notifications import route_event

    reasons = [f"{c['label']} (-{c['deduction']})" for c in sorted(r["components"], key=lambda c: -c["deduction"])
               if c["deduction"]][:3]
    todo = [x["title"] for x in recommendations(db, website, limit=3)]
    body = (f"The security score of {website.name} fell from {prev.score} ({prev.grade}) on {prev.day:%d %b} to "
            f"{r['score']} ({r['grade']}) today.\n\n"
            + (f"Main reasons: {'; '.join(reasons)}.\n\n" if reasons else "")
            + (("What to do next:\n" + "\n".join(f"  - {t}" for t in todo) + "\n\n") if todo else "")
            + f"Malware: {r['cleaned']['label']}. {r['secured']['label']}.")
    link = f"{get_settings().public_base_url}/app/{website.tenant_id}/websites/{website.id}/profile"
    route_event(db, tenant_id=website.tenant_id, website=website, event_type="score_drop",
                severity="high" if r["grade"] in ("D", "F") else "medium",
                subject=f"Security score of {website.name} dropped to {r['score']} ({r['grade']})",
                body=body, key=f"score_drop:{website.id}:{utcnow().date()}", link=link)


def record_safely(db: Session, website: Website) -> None:
    try:
        with db.begin_nested():
            record(db, website)
    except Exception as exc:  # noqa: BLE001 - scoring never fails the caller
        log.warning("security_score_failed", website=str(website.id), error=f"{type(exc).__name__}: {exc}")


def record_all(db: Session) -> dict[str, Any]:
    n = 0
    for w in db.execute(select(Website)).scalars():
        record_safely(db, w)
        n += 1
    return {"websites": n}


# ---------------------------------------------------------------- report


def report(db: Session, website: Website) -> dict[str, Any]:
    r = compute(db, website)
    rows = db.execute(select(SecurityScore.day, SecurityScore.score, SecurityScore.grade).where(
        SecurityScore.website_id == website.id, SecurityScore.day >= date.today() - timedelta(days=90))
        .order_by(SecurityScore.day)).all()
    history = [{"day": d, "score": s, "grade": g} for d, s, g in rows]
    week_ago = next((h["score"] for h in reversed(history) if h["day"] <= date.today() - timedelta(days=7)
                     and h["score"] is not None), None)
    trend = None if week_ago is None or r["score"] is None else r["score"] - week_ago
    return {**r, "history": history, "trend_7d": trend,
            "executive_summary": _executive(website, r, trend), "technical_summary": _technical(r)}


def _executive(website: Website, r: dict[str, Any], trend: int | None) -> str:
    if r["score"] is None:
        return f"{website.name} has not been checked enough to give it a security score yet."
    mood = {"A": "in good shape", "B": "in reasonable shape", "C": "in need of attention", "D": "at risk",
            "F": "at serious risk"}[r["grade"]]
    parts = [f"{website.name} scores {r['score']}/100 (grade {r['grade']}) and is {mood}"
             + (f", {'up' if trend > 0 else 'down'} {abs(trend)} points on last week" if trend else "") + "."]
    top = sorted((c for c in r["components"] if c["deduction"]), key=lambda c: -c["deduction"])[:2]
    plain = {"malware": "malicious code on the site", "persistence": "ways left for attackers to return",
             "software": "software that needs updating or has known security holes",
             "incidents": "unresolved security alerts", "availability": "the site being down or its certificate",
             "cleanup": "an unfinished clean-up after the recent break-in"}
    if top:
        parts.append("The main concerns are " + " and ".join(plain[c["key"]] for c in top) + ".")
    parts.append(f"Malware: {r['cleaned']['label'].lower()}. Security: {r['secured']['label']}.")
    return " ".join(parts)


def _technical(r: dict[str, Any]) -> list[str]:
    return [f"-{c['deduction']} {c['label']}: " + (", ".join(c["items"]) or c["detail"])
            for c in r["components"] if c["deduction"]]
