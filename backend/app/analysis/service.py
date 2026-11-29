"""Code risk, confidence tiers and persistence checks during a file scan.

1. While the scan downloads files, :class:`CodeRiskCollector` analyses new or changed PHP content (it is called by
   the malware inspector with the bytes already downloaded; nothing is fetched twice, unchanged files keep their
   previous analysis).
2. After WordPress verification, :func:`persist` replaces whole-file analyses of files that differ from the
   official release with an analysis of the injected lines only, drops genuine files, stores the rest, and sets a
   confidence tier on every file with any finding (ClamAV, YARA, code risk, location).
3. :func:`raise_incidents` opens incidents for new likely/confirmed code findings (not already alerted by the
   malware engines) and for new high/critical persistence findings.

Everything here is best-effort and must never fail a scan: errors are logged and the scan continues.
"""

from __future__ import annotations

import posixpath
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.analysis import code_risk, persistence
from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.base import utcnow
from app.models import (
    CodeAnalysis,
    FileInventoryItem,
    PersistenceFinding,
    RemediationAction,
    Website,
)
from app.monitoring import malware, vendor
from app.monitoring.inventory import matches_any
from app.monitoring.rules import DOUBLE_EXT_RE, SCRIPT_EXTENSIONS, SUSPICIOUS_NAME_RE, UPLOAD_DIR_PATTERNS

log = get_logger("threats")

RETAIN_FILE_BYTES = 512 * 1024
RETAIN_TOTAL_BYTES = 48 * 1024 * 1024
MAX_OFFICIAL_DIFFS = 25
INCIDENT_CAP = 30


def path_flags(path: str, vendor_status: str | None = None) -> set[str]:
    """Where a script does not belong (same heuristics as the change rules, applied to the current path)."""
    name = posixpath.basename(path)
    ext = posixpath.splitext(name)[1].lower()
    flags: set[str] = set()
    if ext in SCRIPT_EXTENSIONS:
        if matches_any(path, UPLOAD_DIR_PATTERNS):
            flags.add("script_in_upload_dir")
        if SUSPICIOUS_NAME_RE.search(posixpath.splitext(name)[0]):
            flags.add("suspicious_filename")
        if name.startswith("."):
            flags.add("hidden_script")
    if DOUBLE_EXT_RE.search(name):
        flags.add("double_extension")
    if vendor_status == vendor.UNEXPECTED:
        flags.add("unexpected_in_release")
    return flags


class CodeRiskCollector:
    """Analyses PHP content during the walk (thread-safe; called from download threads)."""

    def __init__(self, db: Session, website_id: uuid.UUID,
                 persistence_observer: persistence.PersistenceObserver | None = None) -> None:
        self._lock = threading.Lock()
        self.persistence = persistence_observer
        self.known = {p: (s, v) for p, s, v in db.execute(
            select(CodeAnalysis.path, CodeAnalysis.sha256, CodeAnalysis.analyser_version)
            .where(CodeAnalysis.website_id == website_id)).all()}
        self.results: dict[str, tuple[str, code_risk.Analysis]] = {}
        self.retained: dict[str, bytes] = {}
        self._retained_bytes = 0
        self.analysed = 0
        self.errors = 0

    def consider(self, path: str, sha256: str, data: bytes) -> None:
        if self.persistence is not None and self.persistence.wants(path):
            self.persistence.observe(path, data)
        if not code_risk.is_php(path) or len(data) > code_risk.MAX_ANALYSE_BYTES:
            return
        if self.known.get(path) == (sha256, code_risk.ANALYSER_VERSION):
            return  # same content, same analyser: the stored analysis stands
        try:
            a = code_risk.analyse(data, path)
        except Exception as exc:  # noqa: BLE001 - analysis must never break a scan
            log.warning("code_analysis_failed", path=path, error=type(exc).__name__)
            with self._lock:
                self.errors += 1
            return
        with self._lock:
            self.analysed += 1
            self.results[path] = (sha256, a)
            # Keep the bytes of risky files for a moment: if the file turns out to be a modified official file,
            # the injected lines are found by comparison with the official copy.
            if a.score and len(data) <= RETAIN_FILE_BYTES and self._retained_bytes + len(data) <= RETAIN_TOTAL_BYTES:
                self.retained[path] = data
                self._retained_bytes += len(data)

    def summary(self) -> dict[str, Any]:
        return {"analysed": self.analysed, "with_indicators": sum(1 for _, a in self.results.values() if a.score),
                "errors": self.errors}


@dataclass
class ThreatState:
    fresh: dict[str, dict[str, Any]] = field(default_factory=dict)  # path -> stored row values (new this scan)
    tiers: dict[str, str] = field(default_factory=dict)
    persistence_new: list[PersistenceFinding] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


def _official_injected(db: Session, website: Website, path: str, data: bytes) -> tuple[code_risk.Analysis, str] | None:
    from app.services.remediation import RemediationError, official_file

    try:
        official, ref = official_file(db, website.id, path)
    except RemediationError:
        return None
    except Exception as exc:  # noqa: BLE001
        log.warning("official_copy_failed", path=path, error=type(exc).__name__)
        return None
    return code_risk.analyse_injected(data, official, path), ref


def persist(db: Session, website: Website, result: Any, vendor_report: vendor.VendorReport | None,
            collector: CodeRiskCollector | None, complete: bool) -> ThreatState:
    state = ThreatState()
    entries = result.entries
    vstatus = vendor_report.status if vendor_report else {}
    now = utcnow()
    diffs = 0
    if collector is not None:
        for path, (sha, a) in collector.results.items():
            vs, ref = vstatus.get(path, (None, None))
            if vs == vendor.VERIFIED:
                continue
            official_compared = False
            source = None
            if vs == vendor.MODIFIED and path in collector.retained and diffs < MAX_OFFICIAL_DIFFS \
                    and get_settings().vendor_checksums_enabled:
                diffs += 1
                got = _official_injected(db, website, path, collector.retained[path])
                if got is not None:
                    a, source = got
                    official_compared = True
            if not a.score:
                continue
            flags = path_flags(path, vs)
            ctx = {"vendor": vs, "release": ref, "locations": sorted(flags), "official_compared": official_compared}
            state.fresh[path] = {
                "sha256": sha, "analyser_version": code_risk.ANALYSER_VERSION, "mode": a.mode, "score": a.score,
                "level": a.level, "details": a.as_dict(), "explanation": code_risk.explain(a, path, ctx),
                "official_ref": source[:200] if source else None, "analysed_at": now}
        collector.retained.clear()
        # Analysed again and now clean (or genuine): remove the old analysis.
        gone = [p for p, (_, a) in collector.results.items() if p not in state.fresh]
        for i in range(0, len(gone), 1000):
            db.execute(delete(CodeAnalysis).where(CodeAnalysis.website_id == website.id,
                                                  CodeAnalysis.path.in_(gone[i:i + 1000])))
    for path, values in state.fresh.items():
        stmt = pg_insert(CodeAnalysis).values(id=uuid.uuid4(), tenant_id=website.tenant_id, website_id=website.id,
                                              path=path, **values)
        db.execute(stmt.on_conflict_do_update(constraint="uq_code_analysis_path", set_=values))
    # Files no longer there, or now identical to the official release.
    verified = {p for p, (s, _) in vstatus.items() if s == vendor.VERIFIED}
    for row in db.execute(select(CodeAnalysis.id, CodeAnalysis.path).where(CodeAnalysis.website_id == website.id)).all():
        if row.path in verified or (complete and row.path not in entries):
            db.execute(delete(CodeAnalysis).where(CodeAnalysis.id == row.id))

    # Confidence tiers: every file with an analysis or a malware-engine finding.
    analyses = {r.path: r for r in db.execute(select(CodeAnalysis).where(CodeAnalysis.website_id == website.id)).scalars()}
    candidates = set(analyses)
    for e in entries.values():
        if e.inspection is not None and e.inspection.status in (malware.INFECTED, malware.SUSPICIOUS):
            candidates.add(e.path)
    for path in candidates:
        e = entries.get(path)
        insp = e.inspection if e is not None else None
        sigs = insp.signatures if insp is not None else []
        if insp is None:  # not seen this scan: keep the stored malware verdict
            item = db.execute(select(FileInventoryItem.malware_signatures, FileInventoryItem.vendor_status)
                              .where(FileInventoryItem.website_id == website.id,
                                     FileInventoryItem.path == path)).first()
            sigs = list(item.malware_signatures or []) if item else []
        vs = vstatus.get(path, (None, None))[0]
        a = analyses.get(path)
        t = code_risk.tier(antivirus=any(s.startswith("clamav:") for s in sigs),
                           yara=any(s.startswith("yara:") for s in sigs), level=a.level if a else None,
                           genuine=vs == vendor.VERIFIED, injected=bool(a and a.mode == "injected"),
                           locations=path_flags(path, vs))
        if t:
            state.tiers[path] = t
        if a is not None and a.tier != t:
            a.tier = t
            if path in state.fresh:
                state.fresh[path]["tier"] = t
    _write_tiers(db, website, state.tiers, analyses)
    state.stats = {"code_analyses": len(analyses), "tiers": {t: sum(1 for x in state.tiers.values() if x == t)
                                                             for t in code_risk.TIERS},
                   "official_diffs": diffs, **(collector.summary() if collector else {})}
    return state


def _write_tiers(db: Session, website: Website, tiers: dict[str, str], analyses: dict[str, CodeAnalysis]) -> None:
    current = {r.path: (r.risk_score, r.risk_level, r.threat_tier) for r in db.execute(
        select(FileInventoryItem.path, FileInventoryItem.risk_score, FileInventoryItem.risk_level,
               FileInventoryItem.threat_tier).where(FileInventoryItem.website_id == website.id,
                                                    (FileInventoryItem.threat_tier.is_not(None))
                                                    | (FileInventoryItem.risk_score.is_not(None)))).all()}
    wanted: dict[str, tuple] = {}
    for path in set(tiers) | set(analyses):
        a = analyses.get(path)
        wanted[path] = (a.score if a else None, a.level if a else None, tiers.get(path))
    for path in set(current) - set(wanted):
        wanted[path] = (None, None, None)
    for path, values in wanted.items():
        if current.get(path) == values:
            continue
        db.execute(update(FileInventoryItem).where(FileInventoryItem.website_id == website.id,
                                                   FileInventoryItem.path == path)
                   .values(risk_score=values[0], risk_level=values[1], threat_tier=values[2]))


# ---------------------------------------------------------------- persistence


def persist_persistence(db: Session, website: Website, result: Any, observer: persistence.PersistenceObserver | None,
                        guarded: set[str], new_paths: set[str], complete: bool, state: ThreatState) -> None:
    if observer is None:
        return
    quarantined: dict[str, Any] = {}
    for a in db.execute(select(RemediationAction).where(RemediationAction.website_id == website.id,
                                                        RemediationAction.action == "quarantine",
                                                        RemediationAction.status == "done")).scalars():
        quarantined[a.path] = max(quarantined.get(a.path, a.performed_at), a.performed_at)
    mu_risk = {p: (r.score, r.level) for p, r in ((r.path, r) for r in db.execute(
        select(CodeAnalysis).where(CodeAnalysis.website_id == website.id)).scalars()) if persistence.is_mu_plugin(p)}
    found = list(observer.findings) + persistence.inventory_checks(result.entries, guarded, new_paths, quarantined,
                                                                   mu_risk)
    now = utcnow()
    existing = {(f.check_key, f.path): f for f in db.execute(
        select(PersistenceFinding).where(PersistenceFinding.website_id == website.id)).scalars()}
    seen = set()
    for f in found:
        key = (f.check, f.path)
        if key in seen:
            continue
        seen.add(key)
        row = existing.get(key)
        if row is None:
            row = PersistenceFinding(id=uuid.uuid4(), tenant_id=website.tenant_id, website_id=website.id,
                                     check_key=f.check, path=f.path, status="open", first_detected_at=now,
                                     severity=f.severity, title=f.title[:300], detail=f.detail[:2000],
                                     evidence=f.evidence, last_seen_at=now)
            db.add(row)
            state.persistence_new.append(row)
            continue
        reopened = row.status != "open"
        escalated = _rank(f.severity) > _rank(row.severity)
        row.severity, row.title, row.detail, row.evidence = f.severity, f.title[:300], f.detail[:2000], f.evidence
        row.last_seen_at = now
        if reopened:
            row.status, row.resolved_at, row.first_detected_at = "open", None, now
        if reopened or escalated:
            state.persistence_new.append(row)
    for key, row in existing.items():
        if key in seen or row.status != "open":
            continue
        if row.check_key in persistence.CONTENT_CHECKS:
            # Resolved when the file was read again and no longer matches, or is gone.
            gone = complete and row.path not in result.entries
            if row.path in observer.observed or gone:
                row.status, row.resolved_at = "resolved", now
        elif complete:
            row.status, row.resolved_at = "resolved", now
    db.flush()


_RANKS = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _rank(s: str) -> int:
    return _RANKS.get(s, 0)


# ---------------------------------------------------------------- incidents


def raise_incidents(db: Session, website: Website, snapshot: Any, result: Any, state: ThreatState,
                    demo: bool) -> list[uuid.UUID]:
    from app.services import incidents as incident_svc
    from app.services.incidents import DetectionSpec, EvidenceSpec

    opened: list[uuid.UUID] = []
    alerted_paths = {e.path for e in result.entries.values() if e.inspection is not None
                     and e.inspection.status in (malware.INFECTED, malware.SUSPICIOUS)}
    n = 0
    for path, row in sorted(state.fresh.items(), key=lambda kv: -kv[1]["score"]):
        t = state.tiers.get(path)
        e = result.entries.get(path)
        alerted = e is not None and e.inspection is not None and e.inspection.status in (malware.INFECTED,
                                                                                         malware.SUSPICIOUS)
        injected_serious = row["mode"] == "injected" and row["level"] in ("high", "critical")
        if alerted or not (t in ("confirmed", "likely") or injected_serious) or n >= INCIDENT_CAP:
            continue
        n += 1
        ex = row["explanation"]
        sev = "critical" if t == "confirmed" or (injected_serious and row["level"] == "critical") else "high"
        spec = DetectionSpec(
            tenant_id=website.tenant_id, website_id=website.id, hosting_account_id=website.hosting_account_id,
            title=(f"Injected code in an official file: {path}" if row["mode"] == "injected"
                   else f"{code_risk.TIER_LABELS.get(t or '', 'Risky')} code: {path}")[:300],
            summary=f"{ex['summary']} {ex['impact']}"[:2000],
            category="malware", finding_class="heuristic_suspicion",
            severity=sev, confidence="high" if t == "confirmed" else "medium",
            detection_source="code_risk", rule_key=f"code_risk_{row['level']}",
            dedupe_key=f"code_risk:{website.id}:{path}",
            recommended_action=ex["remediation"][:2000],
            affected_resources=[{"type": "file", "path": path, "sha256": row["sha256"]}],
            evidence=[EvidenceSpec(kind="scan_result", source="code_risk_analysis",
                                   collection_method=f"static_analysis_{code_risk.ANALYSER_VERSION}",
                                   reference_id=snapshot.id,
                                   content={"path": path, "sha256": row["sha256"], "score": row["score"],
                                            "level": row["level"], "tier": t, "mode": row["mode"],
                                            "indicators": row["details"]["indicators"],
                                            "functions": row["details"]["functions"],
                                            "injected": (row["details"].get("injected") or [])[:50],
                                            "official_release": row["official_ref"],
                                            "false_positive": ex["false_positive"],
                                            "snapshot_id": str(snapshot.id)})],
            requires_human_verification=t != "confirmed", path_for_suppression=path,
            content_sha256=row["sha256"], is_demo=demo,
        )
        inc, created = incident_svc.raise_detection(db, spec)
        alerted_paths.add(path)
        if inc and created:
            opened.append(inc.id)
    for f in state.persistence_new:
        if f.severity not in ("high", "critical"):
            continue
        if f.check_key in ("php_in_uploads", "mu_plugin") and f.path in alerted_paths:
            continue  # the file itself is already the subject of a malware/code incident
        spec = DetectionSpec(
            tenant_id=website.tenant_id, website_id=website.id, hosting_account_id=website.hosting_account_id,
            title=f"{f.title}: {f.path}"[:300], summary=f.detail[:2000], category="suspected_compromise",
            finding_class="suspected_compromise", severity=f.severity, confidence="medium",
            detection_source="persistence_check", rule_key=f"persistence_{f.check_key}",
            dedupe_key=f"persistence:{website.id}:{f.check_key}:{f.path}",
            recommended_action=("Review the finding from a safe environment. If you did not set it up, remove it, then "
                                "look for how it got there (service desk: Investigate entry point). A clean-up is not "
                                "complete while ways back in remain."),
            affected_resources=[{"type": "file", "path": f.path}],
            evidence=[EvidenceSpec(kind="scan_result", source="persistence_check",
                                   collection_method="file_content_rules", reference_id=snapshot.id,
                                   content={"check": f.check_key, "path": f.path, "evidence": f.evidence,
                                            "snapshot_id": str(snapshot.id)})],
            requires_human_verification=True, path_for_suppression=f.path, is_demo=demo,
        )
        inc, created = incident_svc.raise_detection(db, spec)
        if inc and created:
            opened.append(inc.id)
    return opened


# ---------------------------------------------------------------- report (API)


def website_report(db: Session, website: Website) -> dict[str, Any]:
    items = db.execute(select(FileInventoryItem).where(FileInventoryItem.website_id == website.id,
                                                       FileInventoryItem.state == "present",
                                                       FileInventoryItem.threat_tier.is_not(None))).scalars().all()
    analyses = {a.path: a for a in db.execute(select(CodeAnalysis).where(CodeAnalysis.website_id == website.id)).scalars()}
    order = {t: i for i, t in enumerate(code_risk.TIERS)}
    files = []
    for i in sorted(items, key=lambda i: (order.get(i.threat_tier, 9), -(i.risk_score or 0), i.path)):
        a = analyses.get(i.path)
        files.append({
            "path": i.path, "tier": i.threat_tier, "tier_label": code_risk.TIER_LABELS.get(i.threat_tier),
            "risk_score": i.risk_score, "risk_level": i.risk_level, "malware_status": i.malware_status,
            "signatures": [{"name": s, "explanation": malware.describe_signature(s)} for s in i.malware_signatures or []],
            "vendor_status": i.vendor_status, "vendor_ref": i.vendor_ref, "sha256": i.sha256,
            "first_seen_at": i.first_seen_at, "locations": sorted(path_flags(i.path, i.vendor_status)),
            "analysis": None if a is None else {
                "mode": a.mode, "score": a.score, "level": a.level, "official_ref": a.official_ref,
                "analysed_at": a.analysed_at, **a.explanation,
                "indicators": a.details.get("indicators", []), "functions": a.details.get("functions", []),
                "obfuscation": a.details.get("obfuscation", {}), "injected": a.details.get("injected"),
                "removed_lines": a.details.get("removed_lines", 0)},
        })
    findings = db.execute(select(PersistenceFinding).where(PersistenceFinding.website_id == website.id)
                          .order_by(PersistenceFinding.status, PersistenceFinding.first_detected_at.desc())).scalars().all()
    scanned = website.last_successful_scan_at is not None
    checks = []
    for c in persistence.CHECKS:
        mine = [f for f in findings if f.check_key == c["key"] and f.status == "open"]
        if c.get("blocked"):
            status, detail = "not_checked", c["blocked"]
        elif not scanned:
            status, detail = "pending", "Runs with the next file scan."
        else:
            status = "attention" if mine else "passed"
            detail = f"{len(mine)} finding(s)" if mine else "Nothing found in the last scan."
        checks.append({"key": c["key"], "label": c["label"], "status": status, "detail": detail,
                       "open_findings": len(mine)})
    return {
        "files": files,
        "summary": {t: sum(1 for f in files if f["tier"] == t) for t in code_risk.TIERS},
        "persistence": {"checks": checks, "findings": [{
            "id": str(f.id), "check": f.check_key, "check_label": persistence.CHECK_LABELS.get(f.check_key),
            "path": f.path, "severity": f.severity, "title": f.title, "detail": f.detail, "evidence": f.evidence,
            "status": f.status, "first_detected_at": f.first_detected_at, "last_seen_at": f.last_seen_at,
            "resolved_at": f.resolved_at} for f in findings]},
        "last_scan_at": website.last_successful_scan_at,
    }
