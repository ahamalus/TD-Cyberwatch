"""Vulnerability intelligence service: refresh the sources, classify every detected component, persist findings.

Flow
----
* Daily (``cw.vuln_intel_refresh``, with catch-up after outages): the Wordfence feed replaces the cached
  vulnerability records; wordpress.org is asked for the latest release of every detected component; every website
  is re-evaluated; CVEs of open findings are enriched from NVD. Each source runs on its own: a failure is recorded
  in ``intel_provider_status`` and the others continue.
* After every file scan the website is re-evaluated from the cache (new components are looked up on wordpress.org).

Classification of a component (``software_installs.classification``), most serious first:

``confirmed_vulnerable``  the installed version is inside an affected range of a known vulnerability.
``potentially_vulnerable`` a known vulnerability exists but the version (or the range) could not be read.
``unsupported``           closed/removed on wordpress.org: no more fixes will be published.
``outdated``              a newer version exists; no known vulnerability affects the installed one.
``unavailable``           vulnerability information could not be obtained (source not configured, failed or stale,
                          or the installed version is unknown). Never shown as "not vulnerable".
``remediated``            a vulnerability affected this component and no longer does (updated); kept for
                          ``REMEDIATED_DAYS``.
``no_known_issues``       every check ran and found nothing. This depends on what the sources know.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.base import utcnow
from app.models import (
    ComponentRelease,
    CveRecord,
    IntelProviderStatus,
    SoftwareInstall,
    VulnerabilityFinding,
    VulnerabilityRecord,
    Website,
)
from app.models import vulns as V
from app.monitoring import vendor
from app.vulnintel import assessment, versions
from app.vulnintel.providers import Nvd, ProviderError, Wordfence, WordPressOrg

log = get_logger("vulnintel")

RELEASE_MAX_AGE = timedelta(hours=20)
RELEASE_RETRY_ERROR = timedelta(hours=6)
CVE_MAX_AGE = timedelta(days=7)
CVE_RETRY_ERROR = timedelta(hours=6)
REMEDIATED_DAYS = 30
MAX_CONSECUTIVE_RELEASE_ERRORS = 5

COMPONENT_TYPE = {vendor.CORE: "core", vendor.PLUGIN: "plugin", vendor.THEME: "theme"}
PROVIDER_LABELS = {"wordpress_org": "wordpress.org (latest versions)", "wordfence": "Wordfence Intelligence "
                   "(known vulnerabilities)", "nvd": "NVD (CVE scores and known exploitation)"}


# ---------------------------------------------------------------- provider status


def _set_status(db: Session, provider: str, state: str, detail: str | None = None, records: int | None = None,
                meta: dict[str, Any] | None = None) -> None:
    now = utcnow()
    values: dict[str, Any] = {"state": state, "detail": (detail or None) and detail[:1000], "last_attempt_at": now}
    if state == "ok":
        values["last_success_at"] = now
    elif state in ("error", "not_configured"):
        values["last_failure_at"] = now
        values["last_error"] = (detail or "")[:1000] or None
    if records is not None:
        values["records"] = records
    if meta is not None:
        values["meta"] = meta
    stmt = pg_insert(IntelProviderStatus).values(provider=provider, **{"records": 0, "meta": {}, **values})
    db.execute(stmt.on_conflict_do_update(index_elements=["provider"], set_=values))


def provider_statuses(db: Session) -> list[dict[str, Any]]:
    rows = {r.provider: r for r in db.execute(select(IntelProviderStatus)).scalars()}
    out = []
    for p in V.PROVIDERS:
        r = rows.get(p)
        out.append({"provider": p, "label": PROVIDER_LABELS[p], "state": r.state if r else "never_run",
                    "detail": r.detail if r else "Not refreshed yet.", "records": r.records if r else 0,
                    "last_attempt_at": r.last_attempt_at if r else None,
                    "last_success_at": r.last_success_at if r else None,
                    "last_failure_at": r.last_failure_at if r else None,
                    "last_error": r.last_error if r else None, "meta": dict(r.meta or {}) if r else {}})
    return out


def vulnerability_data(db: Session) -> tuple[bool, str | None]:
    """Whether cached vulnerability data can be relied on, and if not, why (in plain words)."""
    row = db.get(IntelProviderStatus, "wordfence")
    max_age = timedelta(hours=get_settings().vuln_intel_max_age_hours)
    if row is None or row.last_success_at is None:
        if row is not None and row.state == "not_configured":
            return False, "Vulnerability information unavailable: the Wordfence Intelligence source is not configured."
        if row is not None and row.detail:
            return False, f"Vulnerability information unavailable: Wordfence Intelligence failed ({row.detail})"
        return False, "Vulnerability information unavailable: the vulnerability sources have not been read yet."
    if row.last_success_at < utcnow() - max_age:
        return False, (f"Vulnerability information unavailable: the last successful Wordfence update was "
                       f"{row.last_success_at:%d %b %Y %H:%M} UTC, older than {max_age.total_seconds() / 3600:.0f} h"
                       + (f" ({row.detail})" if row.detail and row.state != "ok" else "") + ".")
    return True, None


# ---------------------------------------------------------------- refresh: Wordfence


def _handoff_path(feed: str):
    from pathlib import Path

    return Path(get_settings().intel_dir) / f"wordfence-{feed}.json.gz"


def save_handoff(feed: str, body: bytes) -> bool:
    """Keep a feed downloaded by a key test for the background import (gzip, atomic write). Never raises."""
    import gzip
    import os

    try:
        path = _handoff_path(feed)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(gzip.compress(body, compresslevel=1))
        os.replace(tmp, path)
        return True
    except OSError as exc:
        log.warning("wordfence_handoff_not_saved", error=f"{type(exc).__name__}: {exc}")
        return False


def take_handoff(feed: str) -> bytes | None:
    """A feed handed over by a recent key test (removed once read), or None."""
    import gzip
    import time

    path = _handoff_path(feed)
    try:
        age = time.time() - path.stat().st_mtime
    except OSError:
        return None
    try:
        if age > get_settings().wordfence_handoff_max_minutes * 60:
            return None
        return gzip.decompress(path.read_bytes())
    except (OSError, EOFError, ValueError) as exc:
        log.warning("wordfence_handoff_unreadable", error=f"{type(exc).__name__}: {exc}")
        return None
    finally:
        path.unlink(missing_ok=True)


def refresh_wordfence(db: Session, force: bool = True) -> dict[str, Any]:
    """Download the Wordfence v3 feed and replace the cached vulnerability records (all websites are matched against
    this cache; nothing downloads the feed per website or per page view). ``force=False`` reuses the cache when the
    last successful download is younger than CW_WORDFENCE_CACHE_HOURS. A failed download keeps the previous cache."""
    s = get_settings()
    row = db.get(IntelProviderStatus, "wordfence")
    if (not force and row is not None and row.state == "ok" and row.records and row.last_success_at
            and row.last_success_at >= utcnow() - timedelta(hours=s.wordfence_cache_hours)):
        return {"state": "cached", "records": row.records}
    wf = Wordfence()
    meta: dict[str, Any] = {"api_version": wf.api_version, "feed": wf.feed, "endpoint": wf.url()}
    try:
        handed = take_handoff(wf.feed) if wf.configured else None
        if handed is not None:  # downloaded minutes ago by "Save and test": no second download
            log.info("wordfence_handoff_used", feed=wf.feed, bytes=len(handed))
            records, stats = wf.parse(handed, wf.feed)
        else:
            records, stats = wf.fetch()
    except ProviderError as exc:
        prev = dict(row.meta or {}) if row is not None else {}
        meta = {**prev, **meta, "http_status": exc.http_status}
        _set_status(db, "wordfence", exc.state, exc.message, meta=meta)
        log.warning("wordfence_refresh_failed", state=exc.state, endpoint=meta["endpoint"],
                    http_status=exc.http_status, detail=exc.message)
        return {"state": exc.state, "detail": exc.message, "http_status": exc.http_status}
    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in records:
        key = (r.external_id, r.component_type, r.slug)
        if key in merged:  # the same software listed twice: keep all ranges
            merged[key]["affected"] += r.affected
            merged[key]["patched_versions"] = sorted(set(merged[key]["patched_versions"]) | set(r.patched_versions))
            continue
        merged[key] = {"id": uuid.uuid4(), "source": "wordfence", "external_id": r.external_id,
                       "component_type": r.component_type, "slug": r.slug, "title": r.title, "cve": r.cve,
                       "cvss_score": r.cvss_score, "cvss_rating": r.cvss_rating, "affected": list(r.affected),
                       "patched_versions": r.patched_versions, "references": r.references,
                       "published_at": r.published_at, "updated_at": r.updated_at, "description": r.description,
                       "remediation": r.remediation, "cwe": r.cwe, "cvss_vector": r.cvss_vector}
    db.execute(delete(VulnerabilityRecord).where(VulnerabilityRecord.source == "wordfence"))
    rows = list(merged.values())
    for i in range(0, len(rows), 2000):
        db.execute(insert(VulnerabilityRecord), rows[i:i + 2000])
    detail = (f"{stats.vulnerabilities} vulnerabilities from the {stats.feed} feed "
              f"({', '.join(f'{n} {t}' for t, n in sorted(stats.by_type.items()))})"
              + (f"; {stats.unreadable_ranges} with unreadable version ranges" if stats.unreadable_ranges else "")
              + (f"; {wf.note}" if wf.note else ""))
    meta.update({"feed": stats.feed, "endpoint": wf.url(stats.feed), "http_status": 200,
                 "vulnerabilities": stats.vulnerabilities, "note": wf.note or None})
    _set_status(db, "wordfence", "ok", detail, len(rows), meta=meta)
    log.info("wordfence_refresh_ok", endpoint=meta["endpoint"], vulnerabilities=stats.vulnerabilities,
             records=len(rows))
    return {"state": "ok", "records": len(rows), **stats.as_dict()}


# ---------------------------------------------------------------- refresh: wordpress.org


def _components(db: Session, website_id: uuid.UUID | None = None) -> set[tuple[str, str]]:
    q = select(SoftwareInstall.product, SoftwareInstall.slug).distinct()
    if website_id is not None:
        q = q.where(SoftwareInstall.website_id == website_id)
    return {(COMPONENT_TYPE[p], "wordpress" if p == vendor.CORE else s) for p, s in db.execute(q).all()
            if p in COMPONENT_TYPE}


def refresh_releases(db: Session, components: set[tuple[str, str]], force: bool = False,
                     retry_errors: bool = False) -> dict[str, Any]:
    """Look up the latest release of each component on wordpress.org (cached; only stale entries are asked).
    ``retry_errors``: ask again for entries whose last lookup failed, however recent (the daily refresh)."""
    if not components:
        return {"state": "skipped", "checked": 0}
    now = utcnow()
    cached = {(r.component_type, r.slug): r for r in db.execute(select(ComponentRelease)).scalars()}

    def due(key: tuple[str, str]) -> bool:
        r = cached.get(key)
        if r is None or force or (retry_errors and r.status == "error"):
            return True
        return r.fetched_at < now - (RELEASE_RETRY_ERROR if r.status == "error" else RELEASE_MAX_AGE)

    todo = sorted(k for k in components if due(k))
    if not todo:
        return {"state": "cached", "checked": 0}
    wp = WordPressOrg()
    ok = errors = consecutive = 0
    last_error = None
    for ctype, slug in todo:
        if consecutive >= MAX_CONSECUTIVE_RELEASE_ERRORS:
            break  # the source is down: stop asking, the next run retries
        values: dict[str, Any]
        try:
            if ctype == "core":
                values = {"status": "ok", "latest_version": wp.core_latest(), "closed_reason": None,
                          "closed_date": None, "last_updated": None, "detail": None}
            else:
                info = wp.component(ctype, slug)
                values = {"status": info.status, "latest_version": info.latest_version,
                          "closed_reason": info.closed_reason, "closed_date": info.closed_date,
                          "last_updated": info.last_updated, "detail": info.detail,
                          "requires_wp": info.requires_wp, "tested_wp": info.tested_wp,
                          "requires_php": info.requires_php}
            ok += 1
            consecutive = 0
        except ProviderError as exc:
            errors += 1
            consecutive += 1
            last_error = exc.message
            prev = cached.get((ctype, slug))
            # Keep the last known answer; only the status says it could not be refreshed.
            values = {"status": "error", "latest_version": prev.latest_version if prev else None,
                      "closed_reason": prev.closed_reason if prev else None,
                      "closed_date": prev.closed_date if prev else None,
                      "last_updated": prev.last_updated if prev else None, "detail": exc.message[:500]}
        values["fetched_at"] = utcnow()
        stmt = pg_insert(ComponentRelease).values(id=uuid.uuid4(), component_type=ctype, slug=slug, **values)
        db.execute(stmt.on_conflict_do_update(constraint="uq_component_release", set_=values))
    skipped = len(todo) - ok - errors
    if errors and not ok:
        _set_status(db, "wordpress_org", "error", f"{last_error} ({errors} lookups failed"
                    + (f", {skipped} not tried" if skipped else "") + ")")
        state = "error"
    else:
        _set_status(db, "wordpress_org", "ok", f"{ok} components checked"
                    + (f"; {errors} lookups failed: {last_error}" if errors else ""),
                    db.execute(select(func.count()).select_from(ComponentRelease)).scalar_one())
        state = "ok"
    return {"state": state, "checked": ok, "errors": errors, "skipped": skipped}


# ---------------------------------------------------------------- refresh: NVD


def refresh_nvd(db: Session) -> dict[str, Any]:
    s = get_settings()
    now = utcnow()
    wanted = {c for (c,) in db.execute(select(VulnerabilityFinding.cve).where(
        VulnerabilityFinding.status == "open", VulnerabilityFinding.cve.is_not(None)).distinct()).all()}
    if not wanted:
        _set_status(db, "nvd", "ok", "No open findings with a CVE to enrich.")
        return {"state": "ok", "looked_up": 0}
    cached = {r.cve_id: r for r in db.execute(select(CveRecord).where(CveRecord.cve_id.in_(wanted))).scalars()}
    todo = sorted(c for c in wanted if c not in cached or cached[c].fetched_at < now - (
        CVE_RETRY_ERROR if cached[c].status == "error" else CVE_MAX_AGE))[: s.nvd_max_lookups_per_run]
    nvd = Nvd()
    done = 0
    for cve_id in todo:
        try:
            info = nvd.lookup(cve_id)
        except ProviderError as exc:
            _set_status(db, "nvd", "error", f"{exc.message} ({done} of {len(todo)} CVEs updated)")
            return {"state": "error", "looked_up": done, "detail": exc.message}
        values = {"status": info.status, "base_score": info.base_score, "severity": info.severity,
                  "description": info.description, "kev": info.kev, "kev_added": info.kev_added,
                  "kev_due": info.kev_due, "kev_action": info.kev_action, "vector": info.vector, "cwe": info.cwe,
                  "cpe_ranges": info.cpe_ranges, "source": info.source, "detail": None, "fetched_at": utcnow()}
        stmt = pg_insert(CveRecord).values(cve_id=cve_id, **values)
        db.execute(stmt.on_conflict_do_update(index_elements=["cve_id"], set_=values))
        done += 1
    _set_status(db, "nvd", "ok", f"{done} CVEs updated; {len(wanted)} referenced by open findings"
                + ("" if s.nvd_api_key else " (no API key: lower rate limit)"),
                db.execute(select(func.count()).select_from(CveRecord)).scalar_one())
    return {"state": "ok", "looked_up": done}


# ---------------------------------------------------------------- evaluation


def _match(version: str | None, rec: VulnerabilityRecord) -> str | None:
    """confirmed | potential | None (not affected)."""
    if not rec.affected or not version:
        return "potential"
    try:
        return "confirmed" if any(versions.in_range(version, r) for r in rec.affected) else None
    except versions.RangeUnreadable:
        return "potential"


def _key(i: SoftwareInstall) -> tuple[str, str, str]:
    return i.product, i.root, i.slug


def evaluate_website(db: Session, website: Website, fetch: bool = False) -> dict[str, Any]:
    """Classify every component of ``website`` and update its vulnerability findings. ``fetch``: look up components
    missing from the release cache on wordpress.org first (when vulnerability intelligence is enabled)."""
    installs = db.execute(select(SoftwareInstall).where(SoftwareInstall.website_id == website.id)).scalars().all()
    now = utcnow()
    if fetch and get_settings().vuln_intel_enabled and installs:
        try:
            refresh_releases(db, _components(db, website.id))
        except Exception as exc:  # noqa: BLE001 - never let a lookup break the caller (a scan)
            log.warning("release_lookup_failed", website=str(website.id), error=f"{type(exc).__name__}: {exc}")
    data_ok, data_reason = vulnerability_data(db)
    keys = {(COMPONENT_TYPE.get(i.product), "wordpress" if i.product == vendor.CORE else i.slug) for i in installs}
    releases = {(r.component_type, r.slug): r for r in db.execute(select(ComponentRelease)).scalars()
                if (r.component_type, r.slug) in keys}
    records: dict[tuple[str, str], list[VulnerabilityRecord]] = defaultdict(list)
    if data_ok and keys:
        for rec in db.execute(select(VulnerabilityRecord).where(
                func.concat(VulnerabilityRecord.component_type, ":", VulnerabilityRecord.slug).in_(
                    [f"{t}:{s}" for t, s in keys]))).scalars():
            records[(rec.component_type, rec.slug)].append(rec)
    findings = {(f.product, f.root, f.slug, f.source, f.external_id): f for f in db.execute(
        select(VulnerabilityFinding).where(VulnerabilityFinding.website_id == website.id)).scalars()}
    installed = {_key(i): i for i in installs}
    wanted_cves = {r.cve for recs in records.values() for r in recs if r.cve}
    cves = {c.cve_id: c for c in db.execute(select(CveRecord).where(CveRecord.cve_id.in_(wanted_cves))).scalars()} \
        if wanted_cves else {}

    # 1. Open or refresh a finding for every vulnerability that affects an installed component.
    seen: set[tuple] = set()
    if data_ok:
        for inst in installs:
            ckey = (COMPONENT_TYPE.get(inst.product), "wordpress" if inst.product == vendor.CORE else inst.slug)
            for rec in records.get(ckey, []):
                confidence = _match(inst.version, rec)
                if confidence is None:
                    continue
                cname = "WordPress" if inst.product == vendor.CORE else (inst.name or inst.slug)
                flags = assessment.verify(rec, inst.version, cname, ckey[1], cves.get(rec.cve) if rec.cve else None)
                if confidence == "confirmed" and any(x["blocking"] for x in flags):
                    confidence = "potential"  # an ambiguous or inconsistent record is never "confirmed"
                fkey = (*_key(inst), rec.source, rec.external_id)
                seen.add(fkey)
                f = findings.get(fkey)
                values = {"title": rec.title, "cve": rec.cve, "cvss_score": rec.cvss_score,
                          "severity": rec.cvss_rating, "confidence": confidence, "installed_version": inst.version,
                          "patched_versions": rec.patched_versions, "references": rec.references,
                          "verification": flags, "last_seen_at": now}
                if f is None:
                    f = VulnerabilityFinding(id=uuid.uuid4(), tenant_id=website.tenant_id, website_id=website.id,
                                             product=inst.product, root=inst.root, slug=inst.slug, source=rec.source,
                                             external_id=rec.external_id, status="open", first_detected_at=now,
                                             **values)
                    db.add(f)
                    findings[fkey] = f
                else:
                    for k, v in values.items():
                        setattr(f, k, v)
                    if f.status != "open":  # back again (e.g. a downgrade or a restored backup)
                        f.status, f.remediated_at, f.remediation_note = "open", None, None

    # 2. Open findings that no longer apply are remediated. Without reliable data only removal proves it.
    for fkey, f in findings.items():
        if f.status != "open" or fkey in seen:
            continue
        inst = installed.get(fkey[:3])
        if inst is None:
            note = "The component is no longer installed."
        elif not data_ok:
            continue
        elif inst.version and inst.version != f.installed_version:
            note = f"Updated from {f.installed_version or 'an unknown version'} to {inst.version}, which is not affected."
        else:
            note = "No longer listed as affecting this version by Wordfence."
        f.status, f.remediated_at, f.remediation_note = "remediated", now, note

    assessment.mark_duplicates(list(findings.values()))

    # 3. Classify each component.
    recent = now - timedelta(days=REMEDIATED_DAYS)
    counts: dict[str, int] = defaultdict(int)
    for inst in installs:
        ctype = COMPONENT_TYPE.get(inst.product, "plugin")
        rel = releases.get((ctype, "wordpress" if inst.product == vendor.CORE else inst.slug))
        mine = [f for k, f in findings.items() if k[:3] == _key(inst)]
        open_f = [f for f in mine if f.status == "open"]
        latest = rel.latest_version if rel else None
        older = versions.is_older(inst.version, latest) if latest else None
        name = "WordPress" if inst.product == vendor.CORE else (inst.name or inst.slug)
        if any(f.confidence == "confirmed" for f in open_f):
            n = sum(1 for f in open_f if f.confidence == "confirmed")
            fix = _fix_version(open_f)
            cls, detail = V.CONFIRMED_VULNERABLE, (
                f"{name} {inst.version} is affected by {n} known vulnerabilit{'y' if n == 1 else 'ies'}. "
                + (f"Update to {fix} or later." if fix else "No fixed version is published yet: consider removing "
                   "or replacing it."))
        elif open_f:
            check = next((x["detail"] for f in open_f for x in (f.verification or []) if x.get("blocking")), None)
            cls, detail = V.POTENTIALLY_VULNERABLE, (
                f"{len(open_f)} known vulnerabilit{'y' if len(open_f) == 1 else 'ies'} may affect {name}, but "
                + ("its installed version could not be read" if not inst.version else
                   f"the match needs verification: {check}" if check else
                   "the affected versions could not be compared") + ". Check the version and update it.")
        elif rel is not None and rel.status == "closed":
            cls, detail = V.UNSUPPORTED, (
                f"{name} was closed on wordpress.org" + (f" on {rel.closed_date}" if rel.closed_date else "")
                + (f" ({rel.closed_reason})" if rel.closed_reason else "")
                + ". It no longer receives security fixes: replace or remove it.")
        elif older:
            cls, detail = V.OUTDATED, (f"{name} {inst.version} is older than the latest release {latest}. "
                                       "No known vulnerability affects it, but updates often include security "
                                       "fixes." + ("" if data_ok else f" {data_reason}"))
        elif not data_ok:
            cls, detail = V.UNAVAILABLE, data_reason
        elif not inst.version:
            cls, detail = V.UNAVAILABLE, (f"The installed version of {name} could not be read, so it cannot be "
                                          "compared with known vulnerabilities.")
        elif any(f.remediated_at and f.remediated_at >= recent for f in mine):
            cls, detail = V.REMEDIATED, (f"{name} was affected by a known vulnerability; the installed version "
                                         f"{inst.version} no longer is.")
        else:
            cls, detail = V.NO_KNOWN_ISSUES, (
                f"No known vulnerability affects {name} {inst.version}"
                + ("; it is the latest release." if latest and older is False else
                   "; the latest version is unknown (not hosted on wordpress.org)." if rel is not None
                   and rel.status == "not_found" else "."))
        inst.classification, inst.classification_detail = cls, (detail or "")[:1000]
        inst.latest_version, inst.release_status = latest, rel.status if rel else None
        inst.vuln_info = "available" if data_ok else "unavailable"
        inst.evaluated_at = now
        counts[cls] += 1
    db.flush()
    return {"components": len(installs), "classifications": dict(counts),
            "open_findings": sum(1 for f in findings.values() if f.status == "open"),
            "vulnerability_data": "available" if data_ok else "unavailable"}


def _fix_version(open_f: list[VulnerabilityFinding]) -> str | None:
    """Smallest version that fixes every confirmed finding: for each, the first patched version above the installed
    one (advisories can list one patched version per branch), then the highest of those."""
    firsts = []
    for f in open_f:
        if f.confidence != "confirmed":
            continue
        fix = versions.fix_for(f.installed_version, f.patched_versions)
        if not fix:
            return None
        firsts.append(fix)
    return max(firsts, key=versions.parse) if firsts else None


def evaluate_after_scan(db: Session, website: Website) -> None:
    """Called at the end of a file scan; failures are logged, never raised."""
    try:
        with db.begin_nested():
            evaluate_website(db, website, fetch=True)
    except Exception as exc:  # noqa: BLE001
        log.warning("vuln_evaluation_failed", website=str(website.id), error=f"{type(exc).__name__}: {exc}")


_dispatcher = None  # tests replace this to run evaluations synchronously


def set_dispatcher(fn) -> None:
    global _dispatcher
    _dispatcher = fn


def dispatch_evaluation(website_id: uuid.UUID) -> None:
    if _dispatcher is not None:
        _dispatcher(website_id)
        return
    from app.workers.celery_app import celery_app

    celery_app.send_task("cw.vuln_evaluate_website", args=[str(website_id)], queue="checks")


_refresh_dispatcher = None  # tests replace this: fn(kind, attempt=0, countdown=0) runs the job synchronously

# Wordfence limits feed downloads per key ("API key limit exceeded", HTTP 429, no Retry-After; observed 2026-11-29).
# A sync that is rate limited or meets a Wordfence outage tries again later at these delays, then waits for the daily
# sync. The previous cache stays in use meanwhile.
SYNC_RETRY_DELAYS = (2400, 3600, 7200, 14400)


def set_refresh_dispatcher(fn) -> None:
    global _refresh_dispatcher
    _refresh_dispatcher = fn


def dispatch_refresh() -> None:
    """The full refresh (Wordfence, wordpress.org, re-evaluation, NVD) on the checks worker."""
    if _refresh_dispatcher is not None:
        _refresh_dispatcher("full")
        return
    from app.workers.celery_app import celery_app

    celery_app.send_task("cw.vuln_intel_refresh", queue="checks")


def dispatch_wordfence_sync(attempt: int = 0, countdown: int = 0) -> None:
    """Download the Wordfence feed and re-evaluate every website, on the checks worker (after a key is saved, and
    for automatic retries)."""
    if _refresh_dispatcher is not None:
        _refresh_dispatcher("wordfence", attempt=attempt, countdown=countdown)
        return
    from app.workers.celery_app import celery_app

    celery_app.send_task("cw.wordfence_sync", args=[attempt], queue="checks", countdown=countdown)


def _retryable(result: dict[str, Any]) -> bool:
    st = result.get("http_status")
    return result.get("state") == "deferred" or (result.get("state") == "error" and (st is None or st == 429 or st >= 500))


def schedule_sync_retry(db: Session, attempt: int) -> str | None:
    """After a rate-limited or failed sync: queue the next try and note when it will run (shown on the card)."""
    row = db.get(IntelProviderStatus, "wordfence")
    if attempt >= len(SYNC_RETRY_DELAYS):
        if row is not None:
            row.meta = {**(row.meta or {}), "next_retry_at": None}
        return None
    delay = SYNC_RETRY_DELAYS[attempt]
    from app.vulnintel.providers import next_request_at

    key = get_settings().wordfence_api_key
    allowed = next_request_at(key) if key else None
    if allowed is not None:  # never retry before the key's allowance comes back
        delay = max(delay, int((allowed - utcnow()).total_seconds()) + 60)
    when = (utcnow() + timedelta(seconds=delay)).isoformat()
    if row is not None:
        row.meta = {**(row.meta or {}), "next_retry_at": when}
    db.commit()
    try:
        dispatch_wordfence_sync(attempt + 1, delay)
    except Exception as exc:  # noqa: BLE001 - the daily sync still runs
        log.warning("wordfence_retry_not_queued", error=type(exc).__name__)
        return None
    log.info("wordfence_sync_retry_scheduled", attempt=attempt + 1, delay_seconds=delay)
    return when


def sync_wordfence(db: Session, attempt: int = 0) -> dict[str, Any]:
    """One Wordfence sync: download, store, re-evaluate every website so new findings appear; reschedule itself if
    Wordfence rate limits or fails (``attempt`` counts the retries so far)."""
    result = refresh_wordfence(db)
    db.commit()
    if result["state"] == "ok":
        row = db.get(IntelProviderStatus, "wordfence")
        row.meta = {**(row.meta or {}), "next_retry_at": None}
        result["evaluate"] = _evaluate_all(db)
        db.commit()
    elif result["state"] != "not_configured" and _retryable(result):
        result["next_retry_at"] = schedule_sync_retry(db, attempt)
    return result


def ensure_fresh(db: Session) -> None:
    """Refresh the Wordfence cache if it is unusable (used by investigations, which need current data)."""
    if not get_settings().vuln_intel_enabled:
        return
    ok, _ = vulnerability_data(db)
    if not ok:
        refresh_wordfence(db, force=False)


# ---------------------------------------------------------------- daily refresh


def refresh_all(db: Session) -> dict[str, Any]:
    """The daily job. Each step commits on its own so one failing source never discards another's work."""
    s = get_settings()
    result: dict[str, Any] = {}
    steps = []
    if s.vuln_intel_enabled:
        steps += [("wordfence", lambda: refresh_wordfence(db)),
                  ("wordpress_org", lambda: refresh_releases(db, _components(db), retry_errors=True))]
    else:
        for p in V.PROVIDERS:
            _set_status(db, p, "disabled", "Vulnerability intelligence is switched off (CW_VULN_INTEL_ENABLED).")
        db.commit()
    steps.append(("evaluate", lambda: _evaluate_all(db)))
    if s.vuln_intel_enabled:
        steps.append(("nvd", lambda: refresh_nvd(db)))
    if s.vuln_intel_enabled:
        # NVD data (affected ranges, scores) feeds the verification checks: re-evaluate once it changed.
        steps.append(("evaluate_after_nvd", lambda: _evaluate_all(db) if (result.get("nvd") or {}).get("looked_up")
                      else {"state": "skipped"}))
    for name, step in steps:
        try:
            result[name] = step()
            db.commit()
            if name == "wordfence" and _retryable(result[name]):
                result[name]["next_retry_at"] = schedule_sync_retry(db, 0)
        except Exception as exc:  # noqa: BLE001 - one step's failure is recorded; the others still run
            db.rollback()
            log.error("vuln_refresh_step_failed", step=name, error=f"{type(exc).__name__}: {exc}")
            result[name] = {"state": "error", "detail": f"{type(exc).__name__}: {str(exc)[:300]}"}
            if name in V.PROVIDERS:
                _set_status(db, name, "error", f"Unexpected error: {type(exc).__name__}")
                db.commit()
    return result


def _evaluate_all(db: Session) -> dict[str, Any]:
    ids = [w for (w,) in db.execute(select(SoftwareInstall.website_id).distinct()).all()]
    totals: dict[str, int] = defaultdict(int)
    for wid in ids:
        website = db.get(Website, wid)
        if website is None:
            continue
        r = evaluate_website(db, website)
        for k, n in r["classifications"].items():
            totals[k] += n
    return {"websites": len(ids), "classifications": dict(totals)}


# ---------------------------------------------------------------- report (API, investigations)

_ORDER = {c: i for i, c in enumerate(V.CLASSIFICATIONS)}


def _compromise_signals(db: Session, website: Website) -> dict[str, list]:
    """Signs of compromise CyberWatch holds for a website, for the exposure assessment (no new scanning)."""
    import json as _json

    from app.models import CodeAnalysis, Incident, PersistenceFinding

    code = [(p, t) for p, t in db.execute(select(CodeAnalysis.path, CodeAnalysis.tier).where(
        CodeAnalysis.website_id == website.id, CodeAnalysis.tier.in_(("confirmed", "likely", "suspicious")))).all()]
    persistence = [(p, t, s) for p, t, s in db.execute(select(
        PersistenceFinding.path, PersistenceFinding.title, PersistenceFinding.severity).where(
        PersistenceFinding.website_id == website.id, PersistenceFinding.status == "open")).all()]
    incidents = []
    for inc in db.execute(select(Incident).where(
            Incident.website_id == website.id, Incident.is_false_positive.is_(False),
            Incident.status.in_(("new", "acknowledged", "investigating", "contained")),
            Incident.category.in_(("malware", "suspected_compromise", "log_activity", "file_integrity")))
            .limit(500)).scalars():
        incidents.append((inc.reference, inc.title, inc.category,
                          _json.dumps(inc.affected_resources, default=str)[:20000] + " " + (inc.summary or "")[:2000]))
    return {"code": code, "persistence": persistence, "incidents": incidents}


def website_report(db: Session, website: Website) -> dict[str, Any]:
    installs = db.execute(select(SoftwareInstall).where(SoftwareInstall.website_id == website.id)).scalars().all()
    findings = db.execute(select(VulnerabilityFinding).where(VulnerabilityFinding.website_id == website.id)
                          .order_by(VulnerabilityFinding.status, VulnerabilityFinding.cvss_score.desc().nulls_last(),
                                    VulnerabilityFinding.first_detected_at)).scalars().all()
    cves = {r.cve_id: r for r in db.execute(select(CveRecord).where(
        CveRecord.cve_id.in_({f.cve for f in findings if f.cve}))).scalars()} if findings else {}
    intel: dict[tuple, VulnerabilityRecord] = {}
    if findings:
        for rec in db.execute(select(VulnerabilityRecord).where(
                VulnerabilityRecord.external_id.in_({f.external_id for f in findings}))).scalars():
            intel[(rec.source, rec.external_id, rec.component_type, rec.slug)] = rec
    # Per component: its release data, the WordPress version at the same root, its open findings, a plan and the
    # exposure-versus-compromise assessment; per finding: verification flags and the explanation.
    keys = {(COMPONENT_TYPE.get(i.product, "plugin"), "wordpress" if i.product == vendor.CORE else i.slug) for i in installs}
    releases = {(r.component_type, r.slug): r for r in db.execute(select(ComponentRelease)).scalars()
                if (r.component_type, r.slug) in keys} if installs else {}
    core_at = {i.root: i.version for i in installs if i.product == vendor.CORE}
    open_orm: dict[tuple, list[VulnerabilityFinding]] = defaultdict(list)
    for f in findings:
        if f.status == "open":
            open_orm[(f.product, f.root, f.slug)].append(f)
    signals = _compromise_signals(db, website)
    comp_info: dict[tuple, dict] = {}
    for i in installs:
        ctype = COMPONENT_TYPE.get(i.product, "plugin")
        comp = {"type": ctype, "slug": "wordpress" if i.product == vendor.CORE else i.slug, "root": i.root,
                "name": "WordPress" if i.product == vendor.CORE else (i.name or i.slug), "version": i.version}
        mine = open_orm.get(_key(i), [])
        plan = assessment.component_plan(comp, releases.get((ctype, comp["slug"])), mine, core_at.get(i.root))
        comp_info[_key(i)] = {"comp": comp, "plan": plan,
                              "exposure": assessment.exposure(comp, bool(mine), signals, website.last_scan_at)}

    by_comp: dict[tuple, list[dict]] = defaultdict(list)
    out_findings = []
    for f in findings:
        nvd = cves.get(f.cve) if f.cve else None
        rec = intel.get((f.source, f.external_id, COMPONENT_TYPE.get(f.product, "plugin"),
                         "wordpress" if f.product == vendor.CORE else f.slug))
        nvd_ok = nvd is not None and nvd.status == "ok"
        info = comp_info.get((f.product, f.root, f.slug))
        item = {"id": str(f.id), "product": f.product, "root": f.root, "slug": f.slug, "source": f.source,
                "external_id": f.external_id, "title": f.title, "cve": f.cve,
                "cvss_score": f.cvss_score if f.cvss_score is not None else (nvd.base_score if nvd_ok else None),
                "severity": (f.severity or (nvd.severity if nvd_ok else None) or "").lower() or None,
                "confidence": f.confidence, "installed_version": f.installed_version,
                "patched_versions": f.patched_versions,
                "fix_version": versions.fix_for(f.installed_version, f.patched_versions),
                "references": f.references, "status": f.status,
                "remediation_note": f.remediation_note, "first_detected_at": f.first_detected_at,
                "last_seen_at": f.last_seen_at, "remediated_at": f.remediated_at,
                "known_exploited": bool(nvd_ok and nvd.kev), "kev_due": nvd.kev_due if nvd_ok else None,
                "kev_action": nvd.kev_action if nvd_ok else None,
                "nvd_description": nvd.description if nvd_ok else None,
                "nvd_score": nvd.base_score if nvd_ok else None,
                "description": rec.description if rec else None, "remediation": rec.remediation if rec else None,
                "cwe": rec.cwe if rec else None, "cvss_vector": rec.cvss_vector if rec else None,
                "verification": list(f.verification or []),
                "needs_verification": any(x.get("blocking") for x in (f.verification or [])),
                "possible_duplicate": assessment.is_duplicate(f),
                "explanation": assessment.explain(f, rec, nvd, info["comp"] if info else {"name": f.slug,
                                                                                         "root": f.root},
                                                  info["plan"] if info else None)}
        out_findings.append(item)
        by_comp[(f.product, f.root, f.slug)].append(item)
    components = []
    for i in sorted(installs, key=lambda i: (_ORDER.get(i.classification or "", 99), i.product != vendor.CORE,
                                             i.root, i.slug)):
        mine = by_comp.get(_key(i), [])
        info = comp_info[_key(i)]
        components.append({
            "type": COMPONENT_TYPE.get(i.product, "plugin"), "product": i.product, "slug": i.slug,
            "name": "WordPress" if i.product == vendor.CORE else (i.name or i.slug), "root": i.root,
            "version": i.version, "latest_version": i.latest_version, "release_status": i.release_status,
            "outdated": bool(i.latest_version and versions.is_older(i.version, i.latest_version)),
            "classification": i.classification or V.UNAVAILABLE,
            "detail": i.classification_detail or "Not evaluated yet: it is classified after the next scan or the "
                                                 "daily vulnerability refresh.",
            "vuln_info": i.vuln_info or "unavailable", "evaluated_at": i.evaluated_at,
            "open_findings": sum(1 for f in mine if f["status"] == "open"),
            "needs_verification": sum(1 for f in mine if f["status"] == "open" and f["needs_verification"]),
            "worst_cvss": max((f["cvss_score"] or 0 for f in mine if f["status"] == "open"), default=None) or None,
            "plan": info["plan"], "exposure": info["exposure"],
            "checksum_status": i.checksum_status, "last_seen_at": i.last_seen_at})
    data_ok, reason = vulnerability_data(db)
    notes = [] if data_ok else [reason]
    statuses = provider_statuses(db)
    for p in statuses:
        if p["provider"] != "wordfence" and p["state"] == "error":
            notes.append(f"{p['label']} could not be reached on the last attempt: {p['detail']}")
    summary: dict[str, int] = defaultdict(int)
    for c in components:
        summary[c["classification"]] += 1
    return {"components": components, "findings": out_findings, "summary": dict(summary),
            "vulnerability_data": "available" if data_ok else "unavailable", "notes": notes, "providers": statuses,
            "evaluated_at": max((i.evaluated_at for i in installs if i.evaluated_at), default=None)}


# ---------------------------------------------------------------- organisation-wide summary


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def organisation_summary(db: Session, tenant_id: uuid.UUID) -> dict[str, Any]:
    """Open vulnerabilities across all of an organisation's websites: each vulnerability counted once (unique), and
    every affected installation listed separately (the same issue on two websites stays two findings)."""
    rows = db.execute(select(VulnerabilityFinding, Website.name, Website.id).join(
        Website, Website.id == VulnerabilityFinding.website_id).where(
        VulnerabilityFinding.tenant_id == tenant_id, VulnerabilityFinding.status == "open")).all()
    cves = {c.cve_id: c for c in db.execute(select(CveRecord).where(CveRecord.cve_id.in_(
        {f.cve for f, _, _ in rows if f.cve}))).scalars()} if rows else {}
    names = {(i.website_id, i.product, i.root, i.slug): (i.name or i.slug) for i in db.execute(
        select(SoftwareInstall).where(SoftwareInstall.tenant_id == tenant_id)).scalars()}
    vulns: dict[str, dict[str, Any]] = {}
    sites: dict[uuid.UUID, dict[str, Any]] = {}
    installs: set[tuple] = set()
    counts = {"findings": 0, "confirmed": 0, "potential": 0, "needs_verification": 0, "possible_duplicates": 0}
    for f, wname, wid in rows:
        counts["findings"] += 1
        counts["confirmed" if f.confidence == "confirmed" else "potential"] += 1
        flagged = any(x.get("blocking") for x in (f.verification or []))
        counts["needs_verification"] += int(flagged)
        dup = assessment.is_duplicate(f)
        counts["possible_duplicates"] += int(dup)
        ikey = (wid, f.product, f.root, f.slug)
        installs.add(ikey)
        nvd = cves.get(f.cve) if f.cve else None
        kev = bool(nvd is not None and nvd.status == "ok" and nvd.kev)
        v = vulns.setdefault(f.external_id, {
            "id": f.external_id, "cve": f.cve, "title": f.title, "cvss_score": f.cvss_score,
            "severity": (f.severity or "").lower() or None, "known_exploited": kev, "installations": [],
            "websites": set(), "duplicate_of_another": dup})
        v["duplicate_of_another"] = v["duplicate_of_another"] and dup
        v["installations"].append({
            "website_id": str(wid), "website": wname, "root": f.root, "slug": f.slug,
            "component": "WordPress" if f.product == vendor.CORE else names.get(ikey, f.slug),
            "installed_version": f.installed_version, "confidence": f.confidence, "needs_verification": flagged,
            "fix_version": versions.fix_for(f.installed_version, f.patched_versions)})
        v["websites"].add(wid)
        s = sites.setdefault(wid, {"website_id": str(wid), "website": wname, "findings": 0, "vulnerabilities": set(),
                                   "installations": set(), "worst_cvss": None, "known_exploited": 0,
                                   "needs_verification": 0})
        s["findings"] += 1
        s["vulnerabilities"].add(f.external_id)
        s["installations"].add(ikey)
        s["needs_verification"] += int(flagged)
        s["known_exploited"] += int(kev)
        if f.cvss_score is not None and (s["worst_cvss"] is None or f.cvss_score > s["worst_cvss"]):
            s["worst_cvss"] = f.cvss_score
    unique = [v for v in vulns.values() if not v["duplicate_of_another"]]
    by_sev: dict[str, int] = defaultdict(int)
    for v in unique:
        by_sev[v["severity"] or "unknown"] += 1
    top = sorted(unique, key=lambda v: (not v["known_exploited"], -(v["cvss_score"] or 0), -len(v["installations"])))
    for v in vulns.values():
        v["websites"] = len(v["websites"])
    site_rows = sorted(({**s, "vulnerabilities": len(s["vulnerabilities"]), "installations": len(s["installations"])}
                        for s in sites.values()), key=lambda s: -(s["worst_cvss"] or 0))
    return {"unique_vulnerabilities": len(unique), "affected_websites": len(sites),
            "affected_installations": len(installs), "by_severity": dict(by_sev),
            "known_exploited": sum(1 for v in unique if v["known_exploited"]), **counts,
            "top_vulnerabilities": top[:25], "websites": site_rows}
