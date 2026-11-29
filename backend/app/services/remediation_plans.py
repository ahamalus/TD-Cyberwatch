"""Remediation plans: everything needed to clean and secure one website, in a safe order, with verification.

**Build** (:func:`build`) from what CyberWatch currently knows about the website:

1. ``investigate``: find the entry point first, while the evidence (files and their times) is still in place.
2. Files: malicious/unexpected files are quarantined; WordPress core/plugin files that differ from the official
   release are restored (never removed: the site would break). Low-risk code findings are left for review.
3. ``permissions``: files and folders anyone on the server can write to (world-writable) lose group/world write.
4. ``config``: persistence lines in ``.htaccess``, ``.user.ini``/``php.ini`` and ``wp-config.php`` are removed by
   the site's web team or host (manual: CyberWatch replaces or quarantines whole files, it does not edit lines).
5. ``component``: vulnerable, unsupported or outdated core/plugins/themes. Updating needs the CyberWatch WordPress
   plugin connector (roadmap F), so these steps are **blocked** until then and done manually.
6. ``credentials``: after a compromise, passwords and keys are changed last (so the attacker cannot watch the new
   ones being set) and confirmed by a person.

**Run**: automated steps one at a time or all at once (:func:`run_step`, :func:`run_all`), each through the same
safeguards as single remediation actions (authorised request, assigned engineer with an active grant, fingerprint
check, encrypted copy, undo). Manual steps are marked done (or skipped) with a note.

**Verify** (:func:`request_verification`): a new file scan; when it completes, :func:`verify_after_scan` checks
every step against the scan and records the outcome per step (``verified``, ``still_present``, ``reappeared``,
``pending``, ``not_verifiable``) and for the plan (``verified``, ``partial``, ``failed``), and tells the customer.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analysis.persistence import CONTENT_CHECKS
from app.core.logging import get_logger
from app.db.base import utcnow
from app.models import (
    CodeAnalysis,
    FileInventoryItem,
    FileSnapshot,
    FileSnapshotEntry,
    Investigation,
    PersistenceFinding,
    RemediationAction,
    RemediationPlan,
    RemediationPlanStep,
    SecurityAttestation,
    SoftwareInstall,
    Website,
)
from app.models.security import CREDENTIAL_KINDS
from app.services import remediation
from app.services.audit import AuditActor, record

log = get_logger("remediation_plans")

ACTIVE = ("draft", "in_progress", "verifying", "needs_attention")
BAD_COMPONENTS = ("confirmed_vulnerable", "potentially_vulnerable", "unsupported", "outdated")
MAX_FILE_STEPS = 100
MAX_PERMISSION_STEPS = 50
COMPONENT_BLOCKED = ("Updating needs the CyberWatch WordPress plugin connector (not available yet). Update it from the "
                     "WordPress dashboard (Dashboard > Updates) or ask the site's web team, then mark this step done; "
                     "the verification scan checks the version.")
TIER_LABEL = {"confirmed": "confirmed malicious", "likely": "likely malicious", "suspicious": "suspicious"}


class PlanError(Exception):
    def __init__(self, message: str, code: str = "bad_request"):
        super().__init__(message)
        self.message, self.code = message, code


def active_plan(db: Session, ticket_id: uuid.UUID) -> RemediationPlan | None:
    return db.execute(select(RemediationPlan).where(RemediationPlan.ticket_id == ticket_id)
                      .order_by(RemediationPlan.created_at.desc()).limit(1)).scalar_one_or_none()


def steps_of(db: Session, plan: RemediationPlan) -> list[RemediationPlanStep]:
    return list(db.execute(select(RemediationPlanStep).where(RemediationPlanStep.plan_id == plan.id)
                           .order_by(RemediationPlanStep.position)).scalars())


def _latest_snapshot(db: Session, website: Website) -> FileSnapshot | None:
    return db.execute(select(FileSnapshot).where(FileSnapshot.website_id == website.id,
                                                 FileSnapshot.status.in_(["completed", "partial"]))
                      .order_by(FileSnapshot.started_at.desc()).limit(1)).scalar_one_or_none()


def _compromised(db: Session, website: Website) -> bool:
    from app.security.posture import _compromise_at

    return _compromise_at(db, website) is not None


# ---------------------------------------------------------------- build


def build(db: Session, website: Website, ticket: Any, user_id: uuid.UUID, actor: AuditActor) -> RemediationPlan:
    """Create a new plan for the request (an active previous plan is cancelled and replaced)."""
    prev = active_plan(db, ticket.id)
    if prev is not None and prev.status in ACTIVE:
        prev.status, prev.updated_at = "cancelled", utcnow()
    now = utcnow()
    plan = RemediationPlan(id=uuid.uuid4(), tenant_id=website.tenant_id, website_id=website.id, ticket_id=ticket.id,
                           status="draft", created_by=user_id, created_at=now, updated_at=now, outcome={})
    db.add(plan)
    steps: list[dict[str, Any]] = []

    def add(**kw: Any) -> None:
        steps.append(kw)

    investigated = db.execute(select(func.count()).select_from(Investigation).where(
        Investigation.ticket_id == ticket.id, Investigation.status == "done")).scalar_one()
    add(kind="investigate", action="investigate", automated=True, title="Find how the attacker got in",
        reason="Run the entry-point investigation before removing files, while the evidence (files and their times) "
               "is still in place. It reads logs and CyberWatch's records only.",
        status="done" if investigated else "pending")

    # Files.
    analyses = {a.path: a for a in db.execute(select(CodeAnalysis).where(CodeAnalysis.website_id == website.id)).scalars()}
    items = db.execute(select(FileInventoryItem).where(
        FileInventoryItem.website_id == website.id, FileInventoryItem.state == "present",
        (FileInventoryItem.threat_tier.in_(["confirmed", "likely", "suspicious"]))
        | FileInventoryItem.vendor_status.in_(["modified", "unexpected"])
        | FileInventoryItem.malware_status.in_(["infected", "suspicious"]))).scalars().all()
    files: dict[str, tuple[FileInventoryItem, list[str]]] = {}
    for i in items:
        if i.vendor_status == "verified" and i.malware_status != "infected":
            continue
        why = []
        if i.threat_tier in TIER_LABEL:
            a = analyses.get(i.path)
            why.append(f"{TIER_LABEL[i.threat_tier]}" + (f": {a.explanation.get('summary')}" if a else ""))
        if i.vendor_status == "modified":
            why.append(f"differs from the official {i.vendor_ref}")
        if i.vendor_status == "unexpected":
            why.append(f"not part of {i.vendor_ref}")
        if i.malware_status in ("infected", "suspicious") and not why:
            why.append(f"malware scan: {i.malware_status}")
        files[i.path] = (i, why)
    pfind = db.execute(select(PersistenceFinding).where(PersistenceFinding.website_id == website.id,
                                                        PersistenceFinding.status == "open")).scalars().all()
    for f in pfind:
        if f.check_key in ("php_in_uploads", "reappeared") or (f.check_key == "mu_plugin" and f.severity in (
                "high", "critical")):
            item = db.execute(select(FileInventoryItem).where(FileInventoryItem.website_id == website.id,
                                                              FileInventoryItem.path == f.path,
                                                              FileInventoryItem.state == "present")).scalar_one_or_none()
            if item is not None and item.vendor_status != "verified":
                files.setdefault(f.path, (item, []))[1].append(f.title.lower())
    ordered = sorted(files.items(), key=lambda kv: (kv[1][0].vendor_status == "modified", kv[0]))
    for path, (item, why) in ordered[:MAX_FILE_STEPS]:
        restore = item.vendor_status == "modified"
        add(kind="core_file" if restore else ("unexpected_file" if item.vendor_status == "unexpected" else
                                              "malware_file"),
            action="restore_genuine" if restore else "quarantine", automated=True, path=path,
            expected_sha256=item.sha256,
            title=("Restore the official copy of " if restore else "Quarantine ") + path,
            reason="; ".join(dict.fromkeys(why))[:1000] or "flagged by the last scan")

    # Permissions (from the latest scan's file modes).
    snap = _latest_snapshot(db, website)
    if snap is not None:
        loose = db.execute(select(FileSnapshotEntry.path, FileSnapshotEntry.mode, FileSnapshotEntry.entry_type).where(
            FileSnapshotEntry.snapshot_id == snap.id, FileSnapshotEntry.entry_type.in_(["file", "dir"]),
            FileSnapshotEntry.mode.is_not(None), FileSnapshotEntry.mode.op("&")(0o002) != 0)
            .order_by(FileSnapshotEntry.path).limit(MAX_PERMISSION_STEPS + 1)).all()
        for p, mode, etype in loose[:MAX_PERMISSION_STEPS]:
            if p == ".":
                continue
            m = mode & 0o7777
            add(kind="permissions", action="fix_permissions", automated=True, path=p, expected_mode=m,
                title=f"Remove write access for others from {p} ({m:o} -> {m & ~0o022:o})",
                reason=f"This {'folder' if etype == 'dir' else 'file'} can be changed by any account on the server "
                       "(world-writable), which lets other compromised sites on a shared server plant code here.")
        if len(loose) > MAX_PERMISSION_STEPS:
            add(kind="permissions", action="manual", automated=False, title="Review remaining permissions",
                reason=f"More than {MAX_PERMISSION_STEPS} world-writable entries: ask the host to set folders to 755 "
                       "and files to 644 across the site.")

    # Configuration lines (persistence) — manual.
    for f in pfind:
        if f.check_key in CONTENT_CHECKS:
            add(kind="config", action="manual", automated=False, path=f.path, title=f"Edit {f.path}: {f.title}",
                reason=f.detail[:1000], ref={"persistence_finding": str(f.id)})

    # Components — blocked until the WordPress plugin connector exists.
    for c in db.execute(select(SoftwareInstall).where(SoftwareInstall.website_id == website.id,
                                                      SoftwareInstall.classification.in_(BAD_COMPONENTS))
                        .order_by(SoftwareInstall.classification, SoftwareInstall.slug)).scalars():
        name = "WordPress" if c.product == "wordpress-core" else (c.name or c.slug)
        verb = "Replace or remove" if c.classification == "unsupported" else "Update"
        add(kind="component", action="update_component", automated=False, status="blocked",
            blocked_reason=COMPONENT_BLOCKED, path=None,
            title=f"{verb} {name} {c.version or ''}".strip() + (f" (latest {c.latest_version})" if c.latest_version
                                                                and verb == "Update" else ""),
            reason=c.classification_detail or c.classification.replace("_", " "),
            ref={"component": f"{c.product}:{c.root}:{c.slug}"})

    if _compromised(db, website) or any(s["kind"] in ("malware_file", "core_file", "unexpected_file") for s in steps):
        add(kind="credentials", action="manual", automated=False, title="Change passwords and security keys",
            reason="Last, after the clean-up: WordPress administrator passwords, hosting/cPanel, FTP/SFTP and database "
                   "passwords, and the WordPress security keys. Confirm them on the website's Overview (Confirm steps "
                   "done); the verification checks those confirmations.")

    for pos, s in enumerate(steps):
        db.add(RemediationPlanStep(id=uuid.uuid4(), tenant_id=website.tenant_id, plan_id=plan.id, position=pos,
                                   kind=s["kind"], action=s["action"], automated=s["automated"], path=s.get("path"),
                                   title=s["title"][:300], reason=s["reason"][:1000],
                                   blocked_reason=s.get("blocked_reason"), expected_sha256=s.get("expected_sha256"),
                                   expected_mode=s.get("expected_mode"), ref=s.get("ref") or {},
                                   status=s.get("status", "pending"), verification="pending"))
    record(db, "remediation.plan_created", actor=actor, tenant_id=website.tenant_id, target_type="ticket",
           target_id=ticket.id, details={"plan": str(plan.id), "steps": len(steps),
                                         "replaced": str(prev.id) if prev is not None and prev.status == "cancelled"
                                         else None})
    db.flush()
    return plan


# ---------------------------------------------------------------- run


def run_step(db: Session, plan: RemediationPlan, step: RemediationPlanStep, ticket: Any, user_id: uuid.UUID,
             actor: AuditActor) -> RemediationPlanStep:
    if plan.status not in ("draft", "in_progress", "needs_attention"):
        raise PlanError("This plan is not open for changes (it is being verified, verified or replaced).")
    if not step.automated:
        raise PlanError("This step is done by a person; mark it done when it is.")
    if step.status not in ("pending", "failed"):
        raise PlanError("This step has already been done.")
    website = plan_website(db, plan)
    plan.status, plan.updated_at = "in_progress", utcnow()
    step.error = None
    try:
        if step.action == "investigate":
            from app.services import investigation

            inv, created = investigation.start(db, ticket, user_id, actor)
            step.ref = {**(step.ref or {}), "investigation_id": str(inv.id)}
            step.status = "done"
            if created:
                db.flush()
                _after_commit(db, lambda: investigation.dispatch(inv.id))
        elif step.action == "fix_permissions":
            a = remediation.fix_permissions(db, website=website, ticket_id=ticket.id, path=step.path,
                                            expected_mode=step.expected_mode, actor_user_id=user_id, actor=actor)
            step.action_id, step.status, step.error = a.id, "done" if a.status == "done" else "failed", a.error
        else:
            a = remediation.perform(db, website=website, ticket_id=ticket.id, action=step.action, path=step.path,
                                    expected_sha256=step.expected_sha256, actor_user_id=user_id, actor=actor)
            step.action_id, step.status, step.error = a.id, "done" if a.status == "done" else "failed", a.error
    except remediation.RemediationError as exc:
        step.status, step.error = "failed", exc.message[:1000]
    if step.status == "done":
        step.done_at, step.done_by = utcnow(), user_id
    db.flush()
    return step


def run_all(db: Session, plan: RemediationPlan, ticket: Any, user_id: uuid.UUID,
            actor: AuditActor) -> dict[str, int]:
    if plan.status not in ("draft", "in_progress", "needs_attention"):
        raise PlanError("This plan is not open for changes (it is being verified, verified or replaced).")
    done = failed = 0
    for step in steps_of(db, plan):
        if step.automated and step.status in ("pending", "failed"):
            run_step(db, plan, step, ticket, user_id, actor)
            if step.status == "done":
                done += 1
            else:
                failed += 1
    return {"done": done, "failed": failed}


def mark_manual(db: Session, plan: RemediationPlan, step: RemediationPlanStep, user_id: uuid.UUID, note: str | None,
                skip: bool, actor: AuditActor) -> RemediationPlanStep:
    if plan.status not in ("draft", "in_progress", "needs_attention"):
        raise PlanError("This plan is not open for changes.")
    if step.automated and not skip:
        raise PlanError("Automated steps are run, not marked done.")
    if step.status in ("done", "manual_done", "skipped"):
        raise PlanError("This step is already closed.")
    if skip and not (note or "").strip():
        raise PlanError("Say why the step is skipped.")
    step.status = "skipped" if skip else "manual_done"
    step.note, step.done_at, step.done_by = (note or "").strip()[:1000] or None, utcnow(), user_id
    plan.status, plan.updated_at = "in_progress", utcnow()
    record(db, "remediation.plan_step_" + ("skipped" if skip else "marked_done"), actor=actor,
           tenant_id=plan.tenant_id, target_type="ticket", target_id=plan.ticket_id,
           details={"plan": str(plan.id), "step": step.title, "note": step.note})
    db.flush()
    return step


def plan_website(db: Session, plan: RemediationPlan) -> Website:
    return db.get(Website, plan.website_id)


def _after_commit(db: Session, fn) -> None:
    """Queue background work to start once the caller has committed (see :func:`run_queued`)."""
    db.info.setdefault("remediation_after_commit", []).append(fn)


def run_queued(db: Session) -> None:
    """Call after ``db.commit()``: start the background work queued by this request (e.g. investigations)."""
    for fn in db.info.pop("remediation_after_commit", []):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - the work stays recorded; it can be started again
            log.warning("queued_work_failed", error=f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------- verify


def request_verification(db: Session, plan: RemediationPlan, user_id: uuid.UUID, actor: AuditActor):
    """Mark the plan as verifying and queue a file scan. Returns (job, created): dispatch the job after commit."""
    if plan.status not in ("draft", "in_progress", "needs_attention"):
        raise PlanError("This plan cannot be verified now.")
    from app.monitoring import jobs

    website = plan_website(db, plan)
    plan.status, plan.verification_requested_at, plan.updated_at = "verifying", utcnow(), utcnow()
    job = jobs.enqueue(db, tenant_id=website.tenant_id, job_type="file_scan", website_id=website.id,
                       trigger="manual", requested_by=user_id, commit=False)
    record(db, "remediation.plan_verification_requested", actor=actor, tenant_id=plan.tenant_id,
           target_type="ticket", target_id=plan.ticket_id, details={"plan": str(plan.id)})
    return job


def verify_after_scan(db: Session, website: Website, snapshot: FileSnapshot) -> list[RemediationPlan]:
    """Called when a file scan finishes: verify plans waiting for a scan that started after the request."""
    if snapshot.status != "completed":
        return []  # deletions are only proven by a complete scan
    out = []
    for plan in db.execute(select(RemediationPlan).where(
            RemediationPlan.website_id == website.id, RemediationPlan.status == "verifying",
            RemediationPlan.verification_requested_at <= snapshot.started_at)).scalars():
        evaluate(db, plan, website, snapshot)
        out.append(plan)
    return out


def evaluate(db: Session, plan: RemediationPlan, website: Website, snapshot: FileSnapshot) -> dict[str, Any]:
    from app.security import posture

    now = utcnow()
    inv_items = {}
    steps = steps_of(db, plan)
    paths = [s.path for s in steps if s.path]
    if paths:
        inv_items = {i.path: i for i in db.execute(select(FileInventoryItem).where(
            FileInventoryItem.website_id == website.id, FileInventoryItem.path.in_(paths))).scalars()}
    modes = dict(db.execute(select(FileSnapshotEntry.path, FileSnapshotEntry.mode).where(
        FileSnapshotEntry.snapshot_id == snapshot.id,
        FileSnapshotEntry.path.in_([s.path for s in steps if s.kind == "permissions" and s.path]))).all())
    for s in steps:
        if s.status == "skipped":
            s.verification, s.verification_detail = "not_verifiable", f"Skipped: {s.note or ''}"[:500]
            continue
        v, detail = "pending", None
        item = inv_items.get(s.path) if s.path else None
        present = item is not None and item.state == "present"
        if s.action == "quarantine":
            if not present:
                v, detail = "verified", "No longer in the website."
            elif s.status == "done":
                v, detail = "reappeared", "The file was removed but is back: something on the site recreates it."
            else:
                v, detail = "still_present", "Still in the website."
        elif s.action == "restore_genuine":
            if present and item.vendor_status == "verified":
                v, detail = "verified", f"Identical to the official {item.vendor_ref}."
            elif not present:
                v, detail = "still_present", "The file is missing: WordPress may be broken; reinstall the release."
            else:
                v, detail = "still_present", "Still differs from the official release."
        elif s.kind == "permissions" and s.path:
            m = modes.get(s.path)
            if m is None or not (m & 0o022):
                v, detail = "verified", "Others can no longer write to it." if m is not None else "No longer present."
            else:
                v, detail = "still_present", f"Still writable by others ({m & 0o7777:o})."
        elif s.kind == "investigate":
            inv = db.execute(select(Investigation).where(Investigation.ticket_id == plan.ticket_id)
                             .order_by(Investigation.started_at.desc()).limit(1)).scalar_one_or_none()
            if inv is not None and inv.status == "done":
                v, detail = "verified", "Investigation completed."
            elif inv is not None and inv.status == "failed":
                v, detail = "not_verifiable", f"Investigation failed: {inv.error or ''}"[:500]
        elif s.kind == "config":
            fid = (s.ref or {}).get("persistence_finding")
            f = db.get(PersistenceFinding, uuid.UUID(fid)) if fid else None
            if f is None or f.status == "resolved":
                v, detail = "verified", "The scan no longer finds it."
            else:
                v, detail = "still_present", "The scan still finds it."
        elif s.kind == "component":
            product, root, slug = ((s.ref or {}).get("component") or "::").split(":", 2)
            c = db.execute(select(SoftwareInstall).where(SoftwareInstall.website_id == website.id,
                                                         SoftwareInstall.product == product,
                                                         SoftwareInstall.root == root,
                                                         SoftwareInstall.slug == slug)).scalar_one_or_none()
            if c is None:
                v, detail = "verified", "No longer installed."
            elif c.classification in (None, "unavailable"):
                v, detail = "not_verifiable", f"Now {c.version or 'unknown version'}, but version and vulnerability " \
                                              "information is unavailable, so the update cannot be confirmed."
            elif c.classification not in BAD_COMPONENTS:
                v, detail = "verified", f"Now {c.version}: {c.classification.replace('_', ' ') if c.classification else 'checked'}."
            else:
                v, detail = "still_present", (c.classification_detail or c.classification)[:500]
        elif s.kind == "credentials":
            latest = dict(db.execute(select(SecurityAttestation.kind, func.max(SecurityAttestation.attested_at)).where(
                SecurityAttestation.website_id == website.id).group_by(SecurityAttestation.kind)).all())
            missing = [k for k in CREDENTIAL_KINDS if not latest.get(k) or latest[k] < plan.created_at]
            v, detail = ("verified", "All confirmed.") if not missing else (
                "pending", f"Not yet confirmed: {', '.join(k.replace('_', ' ') for k in missing)}.")
        s.verification, s.verification_detail, s.verified_at = v, (detail or "")[:500] or None, now
    _resolve_fixed_incidents(db, website, [s for s in steps if s.verification == "verified" and s.path
                                           and s.kind in ("malware_file", "unexpected_file", "core_file")])
    counts: dict[str, int] = {}
    for s in steps:
        counts[s.verification] = counts.get(s.verification, 0) + 1
    rep = posture.compute(db, website)
    unconfirmed = any(s.verification in ("pending", "not_verifiable") and s.status != "skipped" for s in steps)
    if counts.get("still_present") or counts.get("reappeared"):
        result = "failed"
    elif unconfirmed or rep["cleaned"]["status"] not in ("clean", "cleaned"):
        result = "partial"
    else:
        result = "verified"
    summary = {
        "verified": "Every step is confirmed by the verification scan.",
        "partial": "The automated fixes are confirmed; some steps still need a person (see pending steps).",
        "failed": "Some problems are still there or came back; see the steps marked still present or reappeared.",
    }[result]
    plan.outcome = {"result": result, "summary": summary, "counts": counts, "snapshot_id": str(snapshot.id),
                    "cleaned": rep["cleaned"]["label"], "secured": rep["secured"]["label"], "score": rep["score"]}
    plan.status = "verified" if result == "verified" else "needs_attention"
    plan.verified_at, plan.updated_at = now, now
    _tell_customer(db, plan, result, summary, counts, rep)
    _alert_result(db, plan, website, result, summary, counts, rep)
    record(db, "remediation.plan_verified", tenant_id=plan.tenant_id, target_type="ticket", target_id=plan.ticket_id,
           details={"plan": str(plan.id), "result": result, "counts": counts})
    db.flush()
    return plan.outcome


def _resolve_fixed_incidents(db: Session, website: Website, steps: list[RemediationPlanStep]) -> int:
    """Open incidents about files whose fix the verification scan confirmed are resolved, with the reason."""
    from app.models import Incident
    from app.models.incidents import OPEN_STATUSES
    from app.services import incidents as incident_svc
    from app.services.audit import SYSTEM_ACTOR

    fixed = {s.path: s for s in steps}
    if not fixed:
        return 0
    n = 0
    for inc in db.execute(select(Incident).where(Incident.website_id == website.id,
                                                 Incident.status.in_(OPEN_STATUSES))).scalars():
        paths = [r.get("path") for r in inc.affected_resources or [] if isinstance(r, dict) and r.get("path")]
        if paths and all(p in fixed for p in paths):
            how = "; ".join(sorted({fixed[p].verification_detail or "" for p in paths}))
            incident_svc.change_status(db, inc, "resolved", SYSTEM_ACTOR,
                                       note=f"Resolved by a verified remediation plan: {how}"[:2000])
            n += 1
    return n


def _alert_result(db: Session, plan: RemediationPlan, website: Website, result: str, summary: str,
                  counts: dict[str, int], rep: dict[str, Any]) -> None:
    from app.core.config import get_settings
    from app.services.notifications import route_event

    head = {"verified": "verified clean", "partial": "partly verified", "failed": "found remaining problems"}[result]
    link = (f"{get_settings().public_base_url}/app/{plan.tenant_id}/support/{plan.ticket_id}" if plan.ticket_id
            else None)
    body = (f"The clean-up of {website.name} was checked by a new scan: {head}.\n\n{summary}\n\n"
            f"Steps verified: {counts.get('verified', 0)}; still present: {counts.get('still_present', 0)}; came back: "
            f"{counts.get('reappeared', 0)}; waiting for a person: {counts.get('pending', 0)}.\n\n"
            f"Malware: {rep['cleaned']['label']}. {rep['secured']['label']}. Security score: {rep['score']}.")
    route_event(db, tenant_id=plan.tenant_id, website=website, event_type="remediation_result",
                severity="low" if result == "verified" else "high",
                subject=f"Clean-up of {website.name}: {head}", body=body,
                key=f"plan:{plan.id}:{plan.verified_at:%Y%m%d%H%M%S}", link=link)


def _tell_customer(db: Session, plan: RemediationPlan, result: str, summary: str, counts: dict[str, int],
                   rep: dict[str, Any]) -> None:
    from app.models import SupportTicket
    from app.services import service_desk

    t = db.get(SupportTicket, plan.ticket_id) if plan.ticket_id else None
    if t is None:
        return
    head = {"verified": "Verification passed", "partial": "Verification: automated fixes confirmed",
            "failed": "Verification found remaining problems"}[result]
    body = (f"{head}. {summary} Steps verified: {counts.get('verified', 0)}; still present: "
            f"{counts.get('still_present', 0)}; came back: {counts.get('reappeared', 0)}; waiting: "
            f"{counts.get('pending', 0)}. Malware status: {rep['cleaned']['label']}. {rep['secured']['label']}.")
    try:
        service_desk.add_message(db, t, t.assigned_to or t.created_by, body, staff=True, kind="status")
    except Exception as exc:  # noqa: BLE001 - the outcome is stored on the plan either way
        log.warning("plan_message_failed", plan=str(plan.id), error=f"{type(exc).__name__}: {exc}")


def verify_after_scan_safely(db: Session, website: Website, snapshot: FileSnapshot) -> None:
    try:
        with db.begin_nested():
            verify_after_scan(db, website, snapshot)
    except Exception as exc:  # noqa: BLE001 - verification never fails the scan
        log.error("plan_verification_failed", website=str(website.id), error=f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------- views


def plan_dict(db: Session, plan: RemediationPlan | None, *, customer: bool = False) -> dict[str, Any] | None:
    if plan is None:
        return None
    steps = steps_of(db, plan)
    actions = {a.id: a for a in db.execute(select(RemediationAction).where(
        RemediationAction.id.in_([s.action_id for s in steps if s.action_id]))).scalars()} if steps else {}
    out_steps = []
    for s in steps:
        a = actions.get(s.action_id) if s.action_id else None
        d = {"id": str(s.id), "position": s.position, "kind": s.kind, "action": s.action, "automated": s.automated,
             "path": s.path, "title": s.title, "reason": s.reason, "blocked_reason": s.blocked_reason,
             "status": s.status, "error": s.error, "note": s.note, "done_at": s.done_at,
             "verification": s.verification, "verification_detail": s.verification_detail,
             "verified_at": s.verified_at,
             "quarantine_location": a.quarantine_location if a else None,
             "action_status": a.status if a else None}
        if not customer:
            d.update({"expected_sha256": s.expected_sha256,
                      "expected_mode": oct(s.expected_mode) if s.expected_mode is not None else None,
                      "action_id": str(s.action_id) if s.action_id else None,
                      "can_undo": bool(a and a.status == "done" and (a.backup_key or a.action == "fix_permissions"))})
        out_steps.append(d)
    progress = {k: sum(1 for s in steps if s.status == k) for k in ("pending", "done", "failed", "manual_done",
                                                                     "skipped", "blocked")}
    return {"id": str(plan.id), "status": plan.status, "created_at": plan.created_at, "updated_at": plan.updated_at,
            "verification_requested_at": plan.verification_requested_at, "verified_at": plan.verified_at,
            "outcome": plan.outcome or None, "progress": progress, "steps": out_steps,
            "automated_pending": sum(1 for s in steps if s.automated and s.status in ("pending", "failed"))}


def centre(db: Session, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    """Remediation Centre (staff): every plan with progress and outcome. No file paths (site data)."""
    from app.models import SupportTicket, Tenant

    q = select(RemediationPlan, Website.name, Tenant.name, SupportTicket.reference, SupportTicket.assigned_to).join(
        Website, Website.id == RemediationPlan.website_id).join(Tenant, Tenant.id == RemediationPlan.tenant_id).outerjoin(
        SupportTicket, SupportTicket.id == RemediationPlan.ticket_id)
    if status == "open":
        q = q.where(RemediationPlan.status.in_(ACTIVE))
    elif status:
        q = q.where(RemediationPlan.status == status)
    else:
        q = q.where(RemediationPlan.status != "cancelled")
    rows = db.execute(q.order_by(RemediationPlan.updated_at.desc()).limit(limit)).all()
    counts: dict[uuid.UUID, dict[str, int]] = {}
    ids = [r[0].id for r in rows]
    if ids:
        for pid, st, ver, n in db.execute(select(RemediationPlanStep.plan_id, RemediationPlanStep.status,
                                                 RemediationPlanStep.verification, func.count()).where(
                RemediationPlanStep.plan_id.in_(ids)).group_by(RemediationPlanStep.plan_id, RemediationPlanStep.status,
                                                               RemediationPlanStep.verification)).all():
            c = counts.setdefault(pid, {"total": 0})
            c["total"] += n
            c[st] = c.get(st, 0) + n
            c[f"v_{ver}"] = c.get(f"v_{ver}", 0) + n
    return [{"id": str(p.id), "tenant_id": str(p.tenant_id), "tenant": tname, "website": wname,
             "ticket_id": str(p.ticket_id) if p.ticket_id else None, "ticket_reference": ref,
             "assigned_to": str(assignee) if assignee else None, "status": p.status, "updated_at": p.updated_at,
             "verified_at": p.verified_at, "result": (p.outcome or {}).get("result"), "counts": counts.get(p.id, {})}
            for p, wname, tname, ref, assignee in rows]
