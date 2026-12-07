"""Investigation Centre: one view across every finding, the links between them, and cases to work them.

* **Timeline** (:func:`timeline`): incidents, flagged file changes, risky code, persistence findings, vulnerabilities,
  remediation actions, entry-point investigations and clean-up confirmations, in one chronological list.
* **Leads** (:func:`leads`): findings that belong together, found automatically. Two findings are linked when they
  concern the same file, the same attacker address or the same file content (SHA-256); when a file sits inside a
  plugin or theme with a known vulnerability; or when two serious findings on the same website happened within
  ``NEARBY`` of each other. Each group of linked findings gets a most-likely explanation (exploited vulnerable
  plugin, stolen password, uploaded script, backdoor left behind, tampered official files) with the reasons for
  every link, so the analyst can check the reasoning.
* **Shared indicators** (:func:`indicators`): attacker addresses, malicious file contents and file names seen on
  more than one of the organisation's websites (a campaign, or one compromised hosting account). Staff see the same
  across all organisations as counts only (:func:`platform_indicators`), never which organisations.
* **Cases** (:class:`app.models.InvestigationCase`): a lead (or hand-picked findings) worked by a person: notes,
  conclusion, and an entry-point investigation of the access logs (read-only).

Everything is computed from CyberWatch's own records; nothing is sent anywhere and nothing on the website changes.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.models import (
    CodeAnalysis,
    FileChange,
    Incident,
    Investigation,
    InvestigationCase,
    PersistenceFinding,
    RemediationAction,
    SecurityAttestation,
    Tenant,
    VulnerabilityFinding,
    Website,
)

WINDOW = timedelta(days=90)
NEARBY = timedelta(minutes=30)
MAX_EVENTS = 1500
SEV_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
LEVEL_SEV = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}
# Sources that say nothing about an intrusion; they appear on the timeline but are not correlated.
NOT_CORRELATED = ("availability_check", "tls_check", "connector", "monitoring_engine")
_COMPONENT_PATH = re.compile(r"(?:^|/)wp-content/(plugins|themes)/([^/]+)/")


def _sev(s: str | None) -> str:
    return s if s in SEV_RANK else "low"


def _component_of(path: str | None) -> tuple[str, str] | None:
    m = _COMPONENT_PATH.search(path or "")
    return (m.group(1)[:-1], m.group(2)) if m else None


# ---------------------------------------------------------------- timeline


def _events(db: Session, tenant_id: uuid.UUID, website_id: uuid.UUID | None, since: datetime) -> list[dict[str, Any]]:
    names = dict(db.execute(select(Website.id, Website.name).where(Website.tenant_id == tenant_id)).all())
    out: list[dict[str, Any]] = []

    def scope(q, model):
        q = q.where(model.tenant_id == tenant_id)
        return q.where(model.website_id == website_id) if website_id else q

    def ev(kind: str, rid: uuid.UUID, at: datetime, wid: uuid.UUID | None, severity: str, title: str, *,
           detail: str = "", paths: list[str] | None = None, ips: list[str] | None = None,
           hashes: list[str] | None = None, component: tuple[str, str] | None = None, correlate: bool = True,
           status: str | None = None, extra: dict | None = None) -> None:
        out.append({"id": f"{kind}:{rid}", "kind": kind, "at": at, "website_id": str(wid) if wid else None,
                    "website": names.get(wid), "severity": _sev(severity), "title": title[:300], "detail": detail[:600],
                    "paths": [p for p in (paths or []) if p][:20], "ips": (ips or [])[:20],
                    "hashes": [h for h in (hashes or []) if h][:20],
                    "component": list(component) if component else None, "correlate": correlate, "status": status,
                    **(extra or {})})

    for i in db.execute(scope(select(Incident), Incident).where(Incident.first_detected_at >= since)
                        .order_by(Incident.first_detected_at.desc()).limit(500)).scalars():
        res = [r for r in i.affected_resources or [] if isinstance(r, dict)]
        ev("incident", i.id, i.first_detected_at, i.website_id, i.severity, f"{i.reference}: {i.title}",
           detail=i.summary, paths=[r.get("path") for r in res if r.get("path")],
           ips=[r["value"] for r in res if r.get("type") == "ip_address" and r.get("value")],
           hashes=[r.get("sha256") for r in res if r.get("sha256")],
           correlate=i.detection_source not in NOT_CORRELATED and not i.is_false_positive,
           status="false positive" if i.is_false_positive else i.status,
           extra={"rule": i.rule_key, "source": i.detection_source, "reference": i.reference})
    for c in db.execute(scope(select(FileChange), FileChange).where(
            FileChange.detected_at >= since, FileChange.severity.in_(["medium", "high", "critical"]))
            .order_by(FileChange.detected_at.desc()).limit(400)).scalars():
        ev("file_change", c.id, c.detected_at, c.website_id, c.severity, f"File {c.change_type}: {c.path}",
           detail=", ".join(f.replace("_", " ") for f in c.flags or []), paths=[c.path], hashes=[c.new_sha256],
           component=_component_of(c.path))
    for a in db.execute(scope(select(CodeAnalysis), CodeAnalysis).where(CodeAnalysis.analysed_at >= since)).scalars():
        ev("code_risk", a.id, a.analysed_at, a.website_id, LEVEL_SEV.get(a.level, "low"),
           f"Risky code ({a.level}, {a.score}/100): {a.path}", detail=(a.explanation or {}).get("summary", ""),
           paths=[a.path], hashes=[a.sha256], component=_component_of(a.path),
           correlate=a.level in ("medium", "high", "critical"), extra={"tier": a.tier})
    for f in db.execute(scope(select(PersistenceFinding), PersistenceFinding).where(
            PersistenceFinding.first_detected_at >= since)).scalars():
        ev("persistence", f.id, f.first_detected_at, f.website_id, f.severity, f"{f.title}: {f.path}",
           detail=f.detail, paths=[f.path], status=f.status, correlate=f.severity != "low")
    for v in db.execute(scope(select(VulnerabilityFinding), VulnerabilityFinding).where(
            (VulnerabilityFinding.first_detected_at >= since) | (VulnerabilityFinding.status == "open"))).scalars():
        ctype = {"wordpress-plugin": "plugin", "wordpress-theme": "theme"}.get(v.product)
        ev("vulnerability", v.id, v.first_detected_at, v.website_id, v.severity or "medium",
           f"Known vulnerability in {v.slug} {v.installed_version or ''}: {v.title}",
           detail=(v.cve or "") + (f" · {v.remediation_note}" if v.remediation_note else ""),
           component=(ctype, v.slug) if ctype else None, status=v.status, correlate=v.status == "open")
    for r in db.execute(scope(select(RemediationAction), RemediationAction).where(
            RemediationAction.performed_at >= since)).scalars():
        ev("remediation", r.id, r.performed_at, r.website_id, "informational",
           f"{r.action.replace('_', ' ').capitalize()} {r.path} ({r.status})", paths=[r.path],
           hashes=[r.before_sha256], correlate=False, status=r.status)
    for inv in db.execute(scope(select(Investigation), Investigation).where(Investigation.started_at >= since)).scalars():
        hyps = (inv.result or {}).get("hypotheses") or []
        ips = [a.get("ip") for a in (inv.result or {}).get("attacker_ips") or [] if a.get("ip")]
        ev("investigation", inv.id, inv.finished_at or inv.started_at, inv.website_id, "informational",
           "Entry-point investigation" + (f": {hyps[0]['title']}" if hyps else f" ({inv.status})"),
           detail="; ".join(h.get("title", "") for h in hyps[:3]), ips=ips, correlate=False, status=inv.status)
    for s in db.execute(scope(select(SecurityAttestation), SecurityAttestation).where(
            SecurityAttestation.attested_at >= since)).scalars():
        ev("attestation", s.id, s.attested_at, s.website_id, "informational",
           f"Confirmed: {s.kind.replace('_', ' ')} ({s.attester_role})", detail=s.note or "", correlate=False)
    out.sort(key=lambda e: e["at"], reverse=True)
    return out[:MAX_EVENTS]


def timeline(db: Session, tenant_id: uuid.UUID, website_id: uuid.UUID | None = None, kinds: list[str] | None = None,
             days: int = 90) -> list[dict[str, Any]]:
    events = _events(db, tenant_id, website_id, utcnow() - timedelta(days=min(max(days, 1), 365)))
    return [e for e in events if not kinds or e["kind"] in kinds]


# ---------------------------------------------------------------- leads


class _DSU:
    def __init__(self, n: int) -> None:
        self.p = list(range(n))

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        self.p[self.find(a)] = self.find(b)


def correlate(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    nodes = [e for e in events if e["correlate"]]
    n = len(nodes)
    dsu = _DSU(n)
    links: list[tuple[int, int, str]] = []

    def link(a: int, b: int, why: str) -> None:
        if a != b:
            dsu.union(a, b)
            links.append((a, b, why))

    by_key: dict[tuple, list[int]] = defaultdict(list)
    for i, e in enumerate(nodes):
        site = e["website_id"]
        for p in e["paths"]:
            by_key[("path", site, p)].append(i)
        for h in e["hashes"]:
            by_key[("hash", h)].append(i)
        for ip in e["ips"]:
            by_key[("ip", site, ip)].append(i)
    reasons = {"path": "same file {}", "hash": "same file content ({}…)", "ip": "same address {}"}
    for key, idx in by_key.items():
        label = key[-1][:12] if key[0] == "hash" else key[-1]
        for j in idx[1:]:
            link(idx[0], j, reasons[key[0]].format(label))
    # Files inside a plugin/theme that has an open known vulnerability on the same website.
    vulns = [(i, e) for i, e in enumerate(nodes) if e["kind"] == "vulnerability" and e["component"]]
    for i, e in enumerate(nodes):
        if e["kind"] == "vulnerability" or not e["component"]:
            continue
        for j, v in vulns:
            if v["website_id"] == e["website_id"] and v["component"] == e["component"]:
                link(i, j, f"file belongs to the vulnerable {v['component'][0]} {v['component'][1]}")
                break
    # Serious findings on the same website close together in time.
    serious = sorted((i for i, e in enumerate(nodes) if SEV_RANK[e["severity"]] >= 3 and e["kind"] != "vulnerability"),
                     key=lambda i: (nodes[i]["website_id"] or "", nodes[i]["at"]))
    for a, b in zip(serious, serious[1:], strict=False):
        if nodes[a]["website_id"] == nodes[b]["website_id"] and abs(nodes[b]["at"] - nodes[a]["at"]) <= NEARBY:
            link(a, b, "serious findings within 30 minutes of each other")

    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(n):
        groups[dsu.find(i)].append(i)
    group_links: dict[int, list[str]] = defaultdict(list)
    for a, _, why in links:
        group_links[dsu.find(a)].append(why)
    out = []
    for root, members in groups.items():
        if len(members) < 2:
            continue
        ev = sorted((nodes[i] for i in members), key=lambda e: e["at"])
        key = hashlib.sha256("|".join(sorted(e["id"] for e in ev)).encode()).hexdigest()[:24]
        hyp = _hypothesis(ev, group_links[root])
        out.append({
            "key": key, "title": hyp["title"], "hypothesis": hyp,
            "severity": max((e["severity"] for e in ev), key=SEV_RANK.get),
            "first_at": ev[0]["at"], "last_at": ev[-1]["at"],
            "websites": sorted({e["website"] for e in ev if e["website"]}),
            "website_id": ev[0]["website_id"] if len({e["website_id"] for e in ev}) == 1 else None,
            "reasons": sorted(set(group_links[root]))[:12],
            "members": [{k: e[k] for k in ("id", "kind", "at", "severity", "title", "website", "status")} for e in ev],
        })
    out.sort(key=lambda g: (-SEV_RANK[g["severity"]], -g["last_at"].timestamp()))
    return out


def _hypothesis(ev: list[dict[str, Any]], why: list[str]) -> dict[str, Any]:
    rules = {e.get("rule") or "" for e in ev}
    kinds = {e["kind"] for e in ev}
    vuln_link = next((w for w in why if w.startswith("file belongs to the vulnerable")), None)
    if vuln_link:
        comp = vuln_link.removeprefix("file belongs to the vulnerable ")
        return {"kind": "vulnerable_component", "confidence": "high", "title": f"Attack through the vulnerable {comp}",
                "detail": f"Malicious or changed files sit inside the {comp}, which has a known vulnerability. Update "
                          "or remove it, clean the files, then check the access logs for requests to it."}
    if "log:login_bruteforce_success" in rules:
        return {"kind": "password", "confidence": "high", "title": "Login with a guessed or stolen password",
                "detail": "An address that tried many passwords then signed in successfully, and other findings are "
                          "linked to it. Reset passwords, enable MFA and review what that account changed."}
    if rules & {"log:php_upload_executed", "log:flagged_file_accessed"}:
        return {"kind": "uploaded_script", "confidence": "medium", "title": "An uploaded script was used",
                "detail": "A script that should not be there was requested from the web. Find how it was uploaded "
                          "(the first requests of the addresses that used it often show the way in)."}
    if "persistence" in kinds:
        return {"kind": "persistence", "confidence": "medium", "title": "Backdoor left for re-entry",
                "detail": "The findings include a way back in (auto-prepend file, handler, redirect, must-use plugin). "
                          "Close it before or with the clean-up, or the site will be re-infected."}
    if rules & {"wordpress_core_modified", "wordpress_core_unexpected_file", "wordpress_plugin_modified"}:
        return {"kind": "tampered_files", "confidence": "medium", "title": "Official files were tampered with",
                "detail": "Official WordPress files were changed or extra files planted next to them. Restore the "
                          "official files and look for how the attacker could write to them."}
    return {"kind": "related", "confidence": "low", "title": "Related suspicious activity",
            "detail": "These findings are linked (see the reasons) but do not point to one explanation yet."}


def leads(db: Session, tenant_id: uuid.UUID, website_id: uuid.UUID | None = None) -> list[dict[str, Any]]:
    out = correlate(_events(db, tenant_id, website_id, utcnow() - WINDOW))
    cases = {c.lead_key: c for c in db.execute(select(InvestigationCase).where(
        InvestigationCase.tenant_id == tenant_id, InvestigationCase.lead_key.is_not(None))).scalars()}
    for g in out:
        c = cases.get(g["key"])
        g["case"] = {"id": str(c.id), "reference": c.reference, "status": c.status} if c else None
    return out


# ---------------------------------------------------------------- shared indicators


def indicators(db: Session, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    """Addresses, file contents and file names seen on two or more of the organisation's websites."""
    events = _events(db, tenant_id, None, utcnow() - WINDOW)
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for e in events:
        if not e["correlate"] or not e["website_id"]:
            continue
        keys = [("address", ip) for ip in e["ips"]] + [("file content", h) for h in e["hashes"]]
        if e["kind"] in ("code_risk", "incident", "persistence"):
            keys += [("file name", posixpath.basename(p)) for p in e["paths"]
                     if posixpath.basename(p).lower() not in ("index.php", ".htaccess", "wp-config.php")]
        for k in keys:
            s = seen.setdefault(k, {"type": k[0], "value": k[1], "websites": set(), "events": 0, "first": e["at"],
                                    "last": e["at"]})
            s["websites"].add(e["website"])
            s["events"] += 1
            s["first"], s["last"] = min(s["first"], e["at"]), max(s["last"], e["at"])
    out = [{**s, "websites": sorted(s["websites"])} for s in seen.values() if len(s["websites"]) >= 2]
    out.sort(key=lambda s: (-len(s["websites"]), -s["events"]))
    return out[:100]


def platform_indicators(db: Session) -> list[dict[str, Any]]:
    """Across all organisations (staff): attacker addresses and malicious file contents seen in two or more
    organisations, as counts only. Demo organisations are left out."""
    since = utcnow() - WINDOW
    ip_rows = db.execute(text("""
        SELECT r->>'value' AS v, count(DISTINCT i.tenant_id) AS orgs, count(DISTINCT i.website_id) AS sites,
               min(i.first_detected_at) AS first, max(i.last_observed_at) AS last
        FROM incidents i CROSS JOIN LATERAL jsonb_array_elements(i.affected_resources) r
        WHERE i.first_detected_at >= :since AND i.is_demo = false AND i.is_false_positive = false
          AND r->>'type' = 'ip_address'
        GROUP BY 1 HAVING count(DISTINCT i.tenant_id) >= 2 ORDER BY 2 DESC, 3 DESC LIMIT 50"""), {"since": since}).all()
    hash_rows = db.execute(select(CodeAnalysis.sha256, func.count(func.distinct(CodeAnalysis.tenant_id)),
                                  func.count(func.distinct(CodeAnalysis.website_id)), func.min(CodeAnalysis.analysed_at),
                                  func.max(CodeAnalysis.analysed_at), func.max(CodeAnalysis.level))
                           .join(Tenant, Tenant.id == CodeAnalysis.tenant_id)
                           .where(Tenant.is_demo.is_(False), CodeAnalysis.tier.in_(["confirmed", "likely", "suspicious"]))
                           .group_by(CodeAnalysis.sha256)
                           .having(func.count(func.distinct(CodeAnalysis.tenant_id)) >= 2)
                           .order_by(func.count(func.distinct(CodeAnalysis.tenant_id)).desc()).limit(50)).all()
    return ([{"type": "address", "value": v, "organisations": o, "websites": s, "first": f, "last": la}
             for v, o, s, f, la in ip_rows]
            + [{"type": "file content", "value": h, "organisations": o, "websites": s, "first": f, "last": la,
                "level": lvl} for h, o, s, f, la, lvl in hash_rows])


# ---------------------------------------------------------------- cases


class CaseError(Exception):
    def __init__(self, message: str, code: str = "bad_request"):
        super().__init__(message)
        self.message, self.code = message, code


def _next_reference(db: Session, tenant_id: uuid.UUID) -> str:
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"caseref:{tenant_id}"})
    n = db.execute(select(func.count()).select_from(InvestigationCase).where(
        InvestigationCase.tenant_id == tenant_id)).scalar_one()
    return f"CASE-{n + 1:04d}"


def create_case(db: Session, tenant_id: uuid.UUID, user_id: uuid.UUID, *, lead_key: str | None = None,
                member_ids: list[str] | None = None, title: str | None = None,
                website_id: uuid.UUID | None = None) -> InvestigationCase:
    hyp: dict[str, Any] = {}
    if lead_key:
        existing = db.execute(select(InvestigationCase).where(InvestigationCase.tenant_id == tenant_id,
                                                              InvestigationCase.lead_key == lead_key)).scalar_one_or_none()
        if existing is not None:
            return existing
        lead = next((g for g in leads(db, tenant_id) if g["key"] == lead_key), None)
        if lead is None:
            raise CaseError("This lead no longer exists (its findings changed); reload the leads.", "not_found")
        members = lead["members"]
        hyp = lead["hypothesis"] | {"reasons": lead["reasons"]}
        title = title or lead["title"]
        website_id = uuid.UUID(lead["website_id"]) if lead["website_id"] else None
    else:
        if not member_ids:
            raise CaseError("Choose at least one finding for the case.")
        by_id = {e["id"]: e for e in _events(db, tenant_id, website_id, utcnow() - timedelta(days=365))}
        missing = [m for m in member_ids if m not in by_id]
        if missing:
            raise CaseError("Some findings were not found: " + ", ".join(missing[:5]), "not_found")
        members = [{k: by_id[m][k] for k in ("id", "kind", "at", "severity", "title", "website", "status")}
                   for m in member_ids]
        if not title:
            raise CaseError("Give the case a title.")
    now = utcnow()
    case = InvestigationCase(id=uuid.uuid4(), tenant_id=tenant_id, website_id=website_id,
                             reference=_next_reference(db, tenant_id), title=title[:300], status="open",
                             hypothesis=hyp, lead_key=lead_key, members=_jsonable(members), notes=[],
                             created_by=user_id, created_at=now, updated_at=now)
    db.add(case)
    db.flush()
    return case


def _jsonable(v: Any) -> Any:
    if isinstance(v, datetime):
        return v.isoformat()
    if isinstance(v, dict):
        return {k: _jsonable(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_jsonable(x) for x in v]
    return v


def add_note(case: InvestigationCase, user_id: uuid.UUID, name: str, body: str) -> None:
    case.notes = [*case.notes, {"at": utcnow().isoformat(), "by": str(user_id), "by_name": name, "text": body[:5000]}]
    case.updated_at = utcnow()


def set_status(case: InvestigationCase, status: str, conclusion: str | None) -> None:
    if status == "closed" and not (conclusion or case.conclusion or "").strip():
        raise CaseError("Write a conclusion before closing the case (what happened, what was done).")
    if conclusion is not None:
        case.conclusion = conclusion.strip()[:10000] or None
    case.status = status
    case.closed_at = utcnow() if status == "closed" else None
    case.updated_at = utcnow()


def start_investigation(db: Session, case: InvestigationCase, user_id: uuid.UUID) -> tuple[Investigation, bool]:
    """Entry-point investigation of the case's website (reads its access logs and records; changes nothing)."""
    if case.website_id is None:
        raise CaseError("This case spans several websites; open a case per website to investigate its logs.")
    website = db.get(Website, case.website_id)
    if website is None or website.hosting_account_id is None:
        raise CaseError("The website has no hosting connection, so its logs cannot be read.")
    running = db.execute(select(Investigation).where(
        Investigation.website_id == case.website_id, Investigation.status == "running",
        Investigation.started_at > utcnow() - timedelta(minutes=30))).scalars().first()
    if running:
        case.investigation_id = running.id
        return running, False
    inv = Investigation(id=uuid.uuid4(), tenant_id=case.tenant_id, ticket_id=None, website_id=case.website_id,
                        status="running", requested_by=user_id, started_at=utcnow(), result={})
    db.add(inv)
    db.flush()  # the investigation row must exist before the case points to it
    case.investigation_id, case.updated_at = inv.id, utcnow()
    return inv, True


def case_dict(db: Session, case: InvestigationCase, detail: bool = False) -> dict[str, Any]:
    d = {"id": str(case.id), "reference": case.reference, "title": case.title, "status": case.status,
         "website_id": str(case.website_id) if case.website_id else None,
         "website": db.get(Website, case.website_id).name if case.website_id and db.get(Website, case.website_id)
         else None,
         "hypothesis": case.hypothesis or None, "members": len(case.members), "created_at": case.created_at,
         "updated_at": case.updated_at, "closed_at": case.closed_at}
    if detail:
        inv = db.get(Investigation, case.investigation_id) if case.investigation_id else None
        d.update({"member_list": case.members, "notes": case.notes, "conclusion": case.conclusion,
                  "investigation": None if inv is None else {
                      "id": str(inv.id), "status": inv.status, "started_at": inv.started_at,
                      "finished_at": inv.finished_at, "error": inv.error,
                      "result": inv.result if inv.status == "done" else None}})
    return d
