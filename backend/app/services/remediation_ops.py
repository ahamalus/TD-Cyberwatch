"""Controlled Remediation Engine (Phase B): propose → approve → execute → verify → (roll back).

Every change to a website is a ``RemediationOperation``:

1. **Proposed** by the engineer assigned to an authorised service request (the same gate as file remediation:
   open request, customer authorisation, assigned engineer, active access grant). The proposal records everything an
   approver needs (finding, component, files, target version, expected outcome, risks, compatibility, backup
   evidence, rollback plan) and a *binding*: the exact facts the change depends on. ``proposal_hash`` is the SHA-256
   of that binding.
2. **Approved** by a customer owner, admin or security lead (``remediation:approve``; never a member of Trust Data
   staff, never the proposer) after the backup policy is satisfied, with the website's hostname typed for high-risk
   operations and a separate phrase for permanent deletion. The approval is for that hash only and lapses after
   ``remediation_approval_ttl_hours``.
3. **Executed** by the assigned engineer. The binding is rebuilt from the current state first; if anything material
   changed (installed version, file fingerprints, target), the approval is withdrawn and a new one is needed.
   Only the predefined handlers below run; they read, write, rename and delete files over the separate SFTP
   remediation login, never run commands and never touch the database.
4. **Verified** after the next scan (``verify_after_scan``), and rolled back (automatically on a failure after
   files changed, or on request) with the restored state checked file by file.

Each step is appended to ``events`` only when it actually happened, and every transition is in the audit trail
(hash-chained, tamper-evident). No credentials are ever recorded.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import posixpath
import secrets
import stat
import tarfile
import uuid
from datetime import timedelta
from typing import Any

import paramiko
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.connectors.base import ConnectorError, safe_rel
from app.core.config import get_settings
from app.core.crypto import CredentialVault, EncryptedBlob, get_vault
from app.db.base import utcnow
from app.models import (
    ComponentRelease,
    FileInventoryItem,
    RemediationOperation,
    SoftwareInstall,
    SupportTicket,
    Tenant,
    User,
    VulnerabilityFinding,
    Website,
)
from app.monitoring import vendor
from app.services import backups, storage
from app.services import remediation_packages as packages
from app.services.audit import AuditActor, record
from app.services.remediation import RemediationError, Writer, credential_for, open_writer, website_root

KINDS = ("plugin_update", "theme_update", "component_disable", "component_remove", "file_quarantine",
         "folder_quarantine", "purge")
RISK = {"plugin_update": "high", "theme_update": "high", "component_disable": "high", "component_remove": "high",
        "file_quarantine": "medium", "folder_quarantine": "high", "purge": "critical"}
HIGH_RISK = ("high", "critical")
PURGE_PHRASE = "PERMANENTLY DELETE"
DB_UPGRADE_STATUS = "FILES INSTALLED – AWAITING WORDPRESS DATABASE UPGRADE"

OPEN = ("pending_approval", "info_requested")
ACTIVE = ("approved", "executing", "verifying", "awaiting_db_upgrade", "rolling_back")
OUTCOMES = {
    "resolved": "Successfully Resolved",
    "partially_resolved": "Partially Resolved",
    "awaiting_db_upgrade": "Files Installed – Awaiting Database Upgrade",
    "still_vulnerable": "Still Vulnerable",
    "threat_reappeared": "Threat Reappeared",
    "verification_failed": "Verification Failed",
    "rolled_back": "Rollback Completed",
    "rollback_failed": "Rollback Failed",
}
STATUS_LABELS = {
    "pending_approval": "Awaiting approval", "info_requested": "More information requested",
    "approved": "Approved", "rejected": "Rejected", "cancelled": "Cancelled", "expired": "Approval expired",
    "executing": "Executing", "verifying": "Awaiting verification scan", "failed": "Failed (nothing changed)",
    "rolling_back": "Rolling back", "interrupted": "Interrupted (needs attention)", **OUTCOMES,
}
ATTENTION = ("partially_resolved", "still_vulnerable", "threat_reappeared", "verification_failed", "rollback_failed",
             "failed", "interrupted")
STALE_AFTER = timedelta(minutes=30)
ARCHIVE_DAYS = 90
# Folders that are never quarantined as a whole: they are the site itself.
PROTECTED_FOLDERS = ("", ".", "wp-admin", "wp-includes", "wp-content", "wp-content/plugins", "wp-content/themes",
                     "wp-content/uploads", "wp-content/mu-plugins")
QUARANTINE_DIR = ".cyberwatch-quarantine"
STAGING_DIR = ".cyberwatch-staging"


class OperationError(Exception):
    def __init__(self, message: str, code: str = "operation_refused", details: dict | None = None):
        super().__init__(message)
        self.message, self.code, self.details = message, code, details or {}


# The website check used by verification; replaced in tests (no outbound requests to customer sites from tests).
def probe_availability(url: str) -> tuple[str, str]:
    from app.monitoring.availability import check_availability

    r = check_availability(url)
    return r.outcome, (f"HTTP {r.http_status}" if r.http_status else (r.error_message or r.outcome))


def probe_absent(url: str) -> tuple[bool, str]:
    """Is a removed file really gone from the web? One GET, no redirects followed; anything but a 2xx counts."""
    from app.core.http import pinned_request

    try:
        r = pinned_request("GET", url, allowed_ports=[80, 443], timeout=15.0, max_redirects=0, max_body_bytes=4096)
    except Exception as exc:  # noqa: BLE001
        return True, f"not reachable ({type(exc).__name__})"
    return not (200 <= r.status_code < 300), f"HTTP {r.status_code}"


# ---------------------------------------------------------------- notifications


def approver_emails(db: Session, tenant_id: uuid.UUID) -> list[str]:
    from app.models import TenantMembership

    return list(db.execute(select(User.email).join(TenantMembership, TenantMembership.user_id == User.id).where(
        TenantMembership.tenant_id == tenant_id, TenantMembership.role_key.in_(("owner", "admin", "security_lead")),
        TenantMembership.status == "active", User.is_active.is_(True))).scalars())


def notify(db: Session, op: RemediationOperation, key: str, subject: str, body: str) -> None:
    """Email the organisation's approvers (owners, administrators, security leads) about this change."""
    from app.services.notifications import queue_simple

    link = f"{get_settings().public_base_url.rstrip('/')}/app/{op.tenant_id}/remediation/{op.id}"
    host = ((op.proposal or {}).get("website") or {}).get("hostname", "")
    for r in sorted(set(approver_emails(db, op.tenant_id))):
        queue_simple(db, tenant_id=op.tenant_id, channel="email", recipient=r, category="support",
                     subject=f"[{op.reference}] {subject} - {host}"[:250], body=f"{body}\n\n{link}",
                     idempotency_key=f"remediation:{op.id}:{key}:{r}")


# ---------------------------------------------------------------- helpers


def _now():
    return utcnow()


def _event(op: RemediationOperation, step: str, status: str, detail: str | None = None) -> None:
    op.events = [*op.events, {"at": _now().isoformat(), "step": step, "status": status, "detail": detail}]
    op.updated_at = _now()


def _audit(db: Session, op: RemediationOperation, action: str, actor: AuditActor, outcome: str = "success",
           **details: Any) -> None:
    record(db, f"remediation.operation_{action}", actor=actor, tenant_id=op.tenant_id, target_type="remediation_operation",
           target_id=op.id, outcome=outcome,
           details={"reference": op.reference, "kind": op.kind, "website": str(op.website_id), "status": op.status,
                    "proposal_hash": op.proposal_hash, **details})


def _hash(binding: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def _component_dir(product: str, root: str, slug: str) -> str:
    sub = "plugins" if product == vendor.PLUGIN else "themes"
    return safe_rel(f"{root}wp-content/{sub}/{slug}")


def _name(db: Session, user_id: uuid.UUID | None) -> str | None:
    u = db.get(User, user_id) if user_id else None
    return (u.full_name or u.email) if u else None


def _install(db: Session, website: Website, product: str, slug: str, root: str) -> SoftwareInstall | None:
    return db.execute(select(SoftwareInstall).where(
        SoftwareInstall.website_id == website.id, SoftwareInstall.product == product, SoftwareInstall.slug == slug,
        SoftwareInstall.root == root)).scalar_one_or_none()


def _open_findings(db: Session, website: Website, product: str, slug: str, root: str) -> list[VulnerabilityFinding]:
    return list(db.execute(select(VulnerabilityFinding).where(
        VulnerabilityFinding.website_id == website.id, VulnerabilityFinding.product == product,
        VulnerabilityFinding.slug == slug, VulnerabilityFinding.root == root,
        VulnerabilityFinding.status == "open")).scalars())


def _present(db: Session, website: Website, prefix: str | None = None, paths: list[str] | None = None):
    q = select(FileInventoryItem).where(FileInventoryItem.website_id == website.id,
                                        FileInventoryItem.state == "present")
    if prefix is not None:
        q = q.where(FileInventoryItem.path.like(prefix.replace("%", r"\%").replace("_", r"\_") + "/%"))
    if paths is not None:
        q = q.where(FileInventoryItem.path.in_(paths))
    return list(db.execute(q).scalars())


def _check(checks: list, key: str, label: str, ok: bool | None, detail: str, blocking: bool = True) -> None:
    checks.append({"key": key, "label": label, "ok": ok, "detail": detail, "blocking": blocking and ok is False})


# ---------------------------------------------------------------- proposals


def _update_proposal(db: Session, website: Website, product: str, slug: str, root: str, target: str,
                     checks: list) -> dict[str, Any]:
    from app.vulnintel import versions

    if not packages.SLUG.match(slug) or not packages.VERSION.match(target or ""):
        raise OperationError("The component name or target version is not valid.", "bad_request")
    folder = _component_dir(product, root, slug)
    _check(checks, "path", "Path inside the authorised directory", True, folder)
    inst = _install(db, website, product, slug, root)
    if inst is None or not inst.version:
        raise OperationError("CyberWatch has not detected this component (or its version) on the website.",
                             "not_found")
    _check(checks, "installed", "Installed version", True, inst.version)
    cmp = versions.compare(target, inst.version)
    _check(checks, "target", "Target version is newer", bool(cmp and cmp > 0),
           f"{inst.version} → {target}" if cmp and cmp > 0 else f"{target} is not newer than {inst.version}")
    findings = _open_findings(db, website, product, slug, root)
    fix = versions.fix_for(inst.version, [p for f in findings for p in (f.patched_versions or [])]) if findings else None
    unfixed = [f for f in findings if f.patched_versions
               and all((versions.compare(target, p) or 0) < 0 for p in f.patched_versions)]
    _check(checks, "vulnerability", "Vulnerability record", None if not findings else not unfixed,
           f"{len(findings)} open finding(s); fixed from {fix or 'unknown'}"
           + (f"; {len(unfixed)} not fixed by {target}" if unfixed else ""), blocking=False)
    kind = "plugin" if product == vendor.PLUGIN else "theme"
    rel = db.execute(select(ComponentRelease).where(ComponentRelease.component_type == kind,
                                                    ComponentRelease.slug == slug)).scalar_one_or_none()
    premium = slug.endswith("-pro") or (rel is not None and rel.status == "not_found")
    if premium:
        raise OperationError(f"{inst.name or slug} is not hosted on wordpress.org (premium or private). It is never "
                             "downloaded from another source: update it manually from the vendor's own account "
                             "(guided manual update).", "manual_only")
    if rel is not None and rel.status == "closed":
        _check(checks, "availability", "Package availability", False,
               f"Closed on wordpress.org{': ' + rel.closed_reason if rel.closed_reason else ''}; no update exists.")
    else:
        _check(checks, "availability", "Package availability", None,
               f"Downloaded from wordpress.org and verified at execution (latest known: "
               f"{rel.latest_version if rel and rel.latest_version else 'unknown'}).", blocking=False)
    core = db.execute(select(SoftwareInstall).where(SoftwareInstall.website_id == website.id,
                                                    SoftwareInstall.product == vendor.CORE,
                                                    SoftwareInstall.root == root)).scalar_one_or_none()
    req_wp = rel.requires_wp if rel and rel.latest_version == target else None
    if req_wp and core and core.version:
        ok = (versions.compare(core.version, req_wp) or 0) >= 0
        _check(checks, "requires_wp", "Required WordPress version", ok, f"needs {req_wp}, site runs {core.version}")
    else:
        _check(checks, "requires_wp", "Required WordPress version", None,
               "Checked against the package header at execution.", blocking=False)
    req_php = rel.requires_php if rel and rel.latest_version == target else None
    _check(checks, "requires_php", "Required PHP version", None,
           f"needs PHP {req_php}; CyberWatch cannot read the server's PHP version: confirm it before approving"
           if req_php else "Not stated, or checked from the package at execution.", blocking=False)
    if rel and rel.tested_wp and core and core.version:
        tested = (versions.compare(core.version, rel.tested_wp) or 0) <= 0
        _check(checks, "compatibility", "Compatibility", None if tested else False,
               f"tested up to WordPress {rel.tested_wp}" + ("" if tested else f"; site runs {core.version}"),
               blocking=False)
    if rel and rel.last_updated:
        _check(checks, "maintenance", "Maintenance status", None, f"last updated {rel.last_updated}", blocking=False)
    integrity = packages.integrity_mode(product)
    if product == vendor.PLUGIN:
        sums = packages.published_checksums(db, product, slug, target)
        _check(checks, "checksums", "Published checksums for the target", bool(sums),
               "available" if sums else f"wordpress.org publishes no checksum list for {slug} {target}")
    else:
        _check(checks, "checksums", "Package integrity", None, "Themes have no published checksums: integrity is "
               "transport only (HTTPS from wordpress.org).", blocking=False)
    return {
        "binding": {"product": product, "slug": slug, "root": root, "folder": folder, "from_version": inst.version,
                    "target_version": target, "source": packages.package_url(product, slug, target),
                    "integrity": integrity},
        "component": {"product": product, "slug": slug, "root": root, "name": inst.name or slug,
                      "folder": folder},
        "from_version": inst.version, "findings": findings,
        "expected": f"{inst.name or slug} updated from {inst.version} to {target}"
                    + (f"; {len(findings) - len(unfixed)} of {len(findings)} known vulnerabilities fixed" if findings else ""),
        "risks": ["Plugin or theme updates can change behaviour or break compatibility with other components.",
                  "Some releases upgrade the database on first load; CyberWatch never changes the database and "
                  "will ask for the upgrade to be completed in WordPress if one is detected.",
                  *(["Theme package integrity is transport only (no published checksums)."]
                    if integrity == "transport_only" else [])],
        "rollback": ["Before the change, CyberWatch archives the current folder (encrypted) and keeps the previous "
                     "folder outside the web root when the login can reach one.",
                     "Rollback puts the previous folder back and checks every file against the archived "
                     "fingerprints.",
                     "A database upgrade that WordPress has already run is not undone by a file rollback; restore "
                     "the database from the backup if needed."],
    }


def _component_move_proposal(db: Session, website: Website, kind: str, product: str, slug: str, root: str,
                             checks: list) -> dict[str, Any]:
    if product not in (vendor.PLUGIN, vendor.THEME) or not packages.SLUG.match(slug):
        raise OperationError("Only a plugin or theme can be disabled or removed.", "bad_request")
    folder = _component_dir(product, root, slug)
    inst = _install(db, website, product, slug, root)
    files = sorted((i.path, i.sha256) for i in _present(db, website, prefix=folder))
    if inst is None and not files:
        raise OperationError("CyberWatch has not seen this component on the website.", "not_found")
    _check(checks, "path", "Path inside the authorised directory", True, folder)
    findings = _open_findings(db, website, product, slug, root)
    verb = "disabled" if kind == "component_disable" else "removed (moved to quarantine)"
    return {
        "binding": {"product": product, "slug": slug, "root": root, "folder": folder,
                    "version": inst.version if inst else None, "files": files},
        "component": {"product": product, "slug": slug, "root": root, "name": (inst.name if inst else None) or slug,
                      "folder": folder},
        "from_version": inst.version if inst else None, "findings": findings,
        "expected": f"{(inst.name if inst else None) or slug} {verb}; WordPress stops loading it.",
        "risks": ["Features provided by this component stop working.",
                  "WordPress deactivates a plugin whose folder is missing; restoring the folder does not reactivate "
                  "it (reactivate it in WordPress admin).",
                  "The component's database tables and settings are never touched."],
        "rollback": ["The folder is archived (encrypted) and moved outside the web root when possible.",
                     "Rollback moves it back and checks every file; reactivate the plugin in WordPress afterwards."],
    }


def _files_proposal(db: Session, website: Website, files: list[dict[str, str]], checks: list) -> dict[str, Any]:
    if not files or len(files) > 200:
        raise OperationError("Choose between 1 and 200 files.", "bad_request")
    wanted = {}
    for f in files:
        try:
            wanted[safe_rel(f["path"])] = f.get("sha256")
        except (ConnectorError, KeyError) as exc:
            raise OperationError("A file path is not valid.", "bad_path") from exc
    items = {i.path: i for i in _present(db, website, paths=list(wanted))}
    for p, sha in wanted.items():
        i = items.get(p)
        if i is None:
            raise OperationError(f"{p} is not in the last scan.", "not_found")
        if sha and i.sha256 != sha:
            raise OperationError(f"{p} changed since you reviewed it; reload.", "stale")
        if i.vendor_status in ("verified", "modified"):
            raise OperationError(f"{p} is a WordPress core or plugin file: restore it instead of removing it.",
                                 "bad_request")
    _check(checks, "path", "Paths inside the authorised directory", True, f"{len(wanted)} file(s)")
    bound = sorted((p, items[p].sha256) for p in wanted)
    return {"binding": {"files": bound}, "component": {}, "from_version": None, "findings": [],
            "expected": f"{len(bound)} file(s) taken out of the website.",
            "risks": ["If a file is in fact needed, the page that uses it stops working until it is restored."],
            "rollback": ["Each file is archived (encrypted) and moved outside the web root when possible.",
                         "Rollback puts each file back and checks its fingerprint."]}


def _folder_proposal(db: Session, website: Website, folder: str, checks: list) -> dict[str, Any]:
    try:
        folder = safe_rel(folder)
    except ConnectorError as exc:
        raise OperationError(exc.message, "bad_path") from exc
    norm = folder.rstrip("/")
    if norm in PROTECTED_FOLDERS or norm.endswith(("/wp-admin", "/wp-includes", "/wp-content")):
        raise OperationError(f"{folder or 'The website root'} is part of WordPress itself and is never quarantined "
                             "as a whole.", "bad_request")
    files = sorted((i.path, i.sha256) for i in _present(db, website, prefix=norm))
    if not files:
        raise OperationError("The last scan saw no files in this folder.", "not_found")
    vendor_files = [i.path for i in _present(db, website, prefix=norm) if i.vendor_status in ("verified", "modified")]
    _check(checks, "vendor", "No genuine WordPress files inside", not vendor_files,
           f"{len(vendor_files)} genuine core/plugin file(s) inside" if vendor_files else "none")
    _check(checks, "path", "Path inside the authorised directory", True, norm)
    return {"binding": {"folder": norm, "files": files}, "component": {"folder": norm}, "from_version": None,
            "findings": [], "expected": f"Folder {norm} ({len(files)} files) taken out of the website.",
            "risks": ["Bulk operation: everything in the folder stops being served."],
            "rollback": ["The folder is archived (encrypted) and moved outside the web root when possible.",
                         "Rollback moves it back and checks every file's fingerprint."]}


def _purge_proposal(db: Session, website: Website, source_id: str, checks: list) -> dict[str, Any]:
    try:
        src = db.get(RemediationOperation, uuid.UUID(str(source_id)))
    except ValueError as exc:
        raise OperationError("Unknown operation.", "not_found") from exc
    if src is None or src.website_id != website.id:
        raise OperationError("Unknown operation.", "not_found")
    if src.kind not in ("component_remove", "file_quarantine", "folder_quarantine") or \
            src.status not in ("resolved", "partially_resolved", "verifying", "verification_failed"):
        raise OperationError("Only completed quarantine or removal operations can be permanently deleted.",
                             "bad_request")
    if (src.rollback or {}).get("purged"):
        raise OperationError("Already permanently deleted.", "bad_request")
    locs = sorted(m.get("location") for m in (src.after_state or {}).get("moves", []) if m.get("location"))
    _check(checks, "source", "Quarantined items", True, f"{len(locs)} item(s) on the server; archive "
           f"{'kept' if src.archive_key else 'absent'}")
    return {"binding": {"source": str(src.id), "locations": locs, "archive": bool(src.archive_key)},
            "component": src.component, "from_version": None, "findings": [],
            "expected": f"Quarantined items of {src.reference} permanently deleted (server copies and CyberWatch's "
                        "encrypted archive). This cannot be undone.",
            "risks": ["Permanent: after this, the items can only come back from the site's own backup."],
            "rollback": ["None. Permanent deletion cannot be rolled back."]}


def build_proposal(db: Session, website: Website, kind: str, params: dict[str, Any]) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    if kind in ("plugin_update", "theme_update"):
        product = vendor.PLUGIN if kind == "plugin_update" else vendor.THEME
        p = _update_proposal(db, website, product, params.get("slug") or "", params.get("root") or "",
                             params.get("target_version") or "", checks)
    elif kind in ("component_disable", "component_remove"):
        p = _component_move_proposal(db, website, kind, params.get("product") or "", params.get("slug") or "",
                                     params.get("root") or "", checks)
    elif kind == "file_quarantine":
        p = _files_proposal(db, website, params.get("files") or [], checks)
    elif kind == "folder_quarantine":
        p = _folder_proposal(db, website, params.get("folder") or "", checks)
    elif kind == "purge":
        p = _purge_proposal(db, website, params.get("source_operation_id") or "", checks)
    else:
        raise OperationError("Unknown operation. Database changes, WordPress core upgrades, admin accounts and "
                             "cron jobs are guided manual work, never automatic.", "bad_request")
    p["binding"] = {"kind": kind, "website": str(website.id), **p["binding"]}
    p["checks"] = checks
    return p


def _target_key(kind: str, binding: dict[str, Any]) -> str:
    if binding.get("folder") and kind != "file_quarantine":
        return f"path:{binding['folder']}"[:700]
    if kind == "file_quarantine":
        return "files:" + hashlib.sha256(json.dumps(binding["files"]).encode()).hexdigest()
    return f"purge:{binding.get('source')}"


def propose(db: Session, *, website: Website, ticket: SupportTicket, kind: str, params: dict[str, Any],
            user_id: uuid.UUID, actor: AuditActor, idempotency_key: str | None = None) -> RemediationOperation:
    if idempotency_key:
        existing = db.execute(select(RemediationOperation).where(
            RemediationOperation.tenant_id == website.tenant_id,
            RemediationOperation.idempotency_key == idempotency_key)).scalar_one_or_none()
        if existing is not None:
            return existing
    p = build_proposal(db, website, kind, params)
    blocking = [c for c in p["checks"] if c["blocking"]]
    if blocking:
        raise OperationError("Pre-checks failed: " + "; ".join(f"{c['label']}: {c['detail']}" for c in blocking),
                             "precheck_failed", {"checks": p["checks"]})
    binding = p["binding"]
    now = _now()
    op = RemediationOperation(
        id=uuid.uuid4(), tenant_id=website.tenant_id, website_id=website.id, ticket_id=ticket.id,
        reference=f"RM-{now:%y%m%d}-{secrets.token_hex(3).upper()}", kind=kind,
        target_key=_target_key(kind, binding), component=p["component"], from_version=p["from_version"],
        target_version=binding.get("target_version"), files=[f[0] for f in binding.get("files", [])][:500],
        finding_ids=[str(f.id) for f in p["findings"]], risk=RISK[kind],
        proposal=_proposal_doc(db, website, kind, p), proposal_hash=_hash(binding), status="pending_approval",
        requested_by=user_id, requested_at=now, idempotency_key=idempotency_key, created_at=now, updated_at=now,
        events=[], before_state={}, after_state={}, approval={}, verification={}, rollback={})
    db.add(op)
    _event(op, "proposed", "done", f"Proposed by {_name(db, user_id)}; pre-checks passed.")
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise OperationError("This request was already submitted.", "duplicate") from exc
    _audit(db, op, "proposed", actor)
    notify(db, op, "proposed", "Approval needed", f"Trust Data proposes: {op.proposal['expected_outcome']} "
           "Nothing is changed until an owner, administrator or security lead approves this exact change.")
    return op


def _proposal_doc(db: Session, website: Website, kind: str, p: dict[str, Any]) -> dict[str, Any]:
    tenant = db.get(Tenant, website.tenant_id)
    findings = p["findings"]
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max(findings, key=lambda f: (sev_order.get((f.severity or "").lower(), 0), f.cvss_score or 0), default=None)
    return {
        "organisation": tenant.name if tenant else None,
        "website": {"id": str(website.id), "name": website.name, "hostname": website.hostname, "url": website.url},
        "operation": backups.POLICY[kind]["label"], "kind": kind,
        "findings": [{"id": str(f.id), "title": f.title, "cve": f.cve, "severity": (f.severity or "").lower() or None,
                      "cvss": f.cvss_score, "confidence": f.confidence,
                      "classification": "confirmed" if f.confidence == "confirmed" else "needs verification"}
                     for f in findings][:50],
        "severity": (top.severity or "").lower() or None if top else None, "confidence": top.confidence if top else None,
        "component": p["component"], "files": [f[0] for f in p["binding"].get("files", [])][:200],
        "file_count": len(p["binding"].get("files", [])),
        "target_version": p["binding"].get("target_version"), "from_version": p["from_version"],
        "source": p["binding"].get("source"), "integrity": p["binding"].get("integrity"),
        "expected_outcome": p["expected"], "risks": p["risks"], "rollback_plan": p["rollback"],
        "checks": p["checks"], "binding": p["binding"],
        "policy": backups.POLICY[kind],
        "confirmation": {"hostname": RISK[kind] in HIGH_RISK, "phrase": PURGE_PHRASE if kind == "purge" else None},
    }


# ---------------------------------------------------------------- decisions (customer side)


def expire_if_due(op: RemediationOperation) -> bool:
    if op.status == "approved" and op.approval_expires_at and op.approval_expires_at <= _now():
        op.status = "expired"
        _event(op, "approval_expired", "done", "The approval lapsed before the change was made.")
        return True
    return False


def approve(db: Session, op: RemediationOperation, *, user_id: uuid.UUID, actor: AuditActor, confirm: bool,
            backup_acknowledged: bool, typed_hostname: str | None, phrase: str | None, note: str | None) -> None:
    website = db.get(Website, op.website_id)
    if op.status not in OPEN:
        raise OperationError(f"This operation is {STATUS_LABELS.get(op.status, op.status).lower()}; it cannot be "
                             "approved.", "bad_state")
    if user_id == op.requested_by:
        raise OperationError("The person who proposed a change cannot approve it.", "separation_of_duties")
    if not confirm or not backup_acknowledged:
        raise OperationError("Confirm the change and acknowledge the backup evidence.", "confirmation_required")
    if RISK[op.kind] in HIGH_RISK and (typed_hostname or "").strip().lower() != website.hostname.lower():
        raise OperationError(f"Type the website's name ({website.hostname}) to approve this high-risk change.",
                             "confirmation_required")
    if op.kind == "purge" and (phrase or "").strip() != PURGE_PHRASE:
        raise OperationError(f'Type "{PURGE_PHRASE}" to approve permanent deletion.', "confirmation_required")
    policy = backups.policy_check(db, op.website_id, op.kind)
    if not policy.ok:
        _audit(db, op, "approval_refused", actor, outcome="failure", reason=policy.reason)
        raise OperationError(policy.reason, "backup_required")
    now = _now()
    op.status, op.approved_by, op.approved_at = "approved", user_id, now
    op.approval_expires_at = now + timedelta(hours=get_settings().remediation_approval_ttl_hours)
    op.backup_verification_id = policy.evidence.id if policy.evidence else None
    op.decided_by, op.decided_at, op.decision_note = user_id, now, (note or None)
    op.approval = {"proposal_hash": op.proposal_hash,
                   "backup": json.loads(json.dumps(backups.as_dict(policy.evidence), default=str)),
                   "typed_hostname": bool(typed_hostname), "phrase": bool(phrase), "at": now.isoformat()}
    _event(op, "approved", "done", f"Approved by {_name(db, user_id)} for this exact change "
                                   f"(fingerprint {op.proposal_hash[:12]}); backup: {policy.reason}.")
    try:
        with db.begin_nested():
            db.flush()
    except IntegrityError as exc:
        raise OperationError("Another approved or running change already targets this component or path. Wait "
                             "for it to finish.", "conflict") from exc
    _audit(db, op, "approved", actor, backup_level=policy.evidence.level if policy.evidence else None)


def decide(db: Session, op: RemediationOperation, decision: str, *, user_id: uuid.UUID, actor: AuditActor,
           note: str | None) -> None:
    if decision == "cancel":
        if op.status not in (*OPEN, "approved"):
            raise OperationError("Only a change that has not started can be cancelled.", "bad_state")
        op.status = "cancelled"
    elif decision in ("reject", "request_info"):
        if op.status not in OPEN:
            raise OperationError("Only a change awaiting approval can be rejected or questioned.", "bad_state")
        if user_id == op.requested_by:
            raise OperationError("The proposer cannot decide on their own change.", "separation_of_duties")
        if not (note or "").strip():
            raise OperationError("Say why.", "bad_request")
        op.status = "rejected" if decision == "reject" else "info_requested"
    else:
        raise OperationError("Unknown decision.", "bad_request")
    op.decided_by, op.decided_at, op.decision_note = user_id, _now(), (note or "")[:2000] or None
    _event(op, decision, "done", f"{_name(db, user_id)}: {note}" if note else _name(db, user_id))
    _audit(db, op, decision, actor, note=(note or "")[:300])


# ---------------------------------------------------------------- remote file helpers (SFTP, no commands)


def _lstat(w: Writer, path: str):
    try:
        return w.sftp.lstat(path)
    except OSError:
        return None


def _walk(w: Writer, top: str) -> list[tuple[str, bool, int, int]]:
    """Everything under ``top`` as (relative path, is_dir, size, mode). Refuses links and special files."""
    s = get_settings()
    out: list[tuple[str, bool, int, int]] = []
    stack, total = [""], 0
    while stack:
        sub = stack.pop()
        for a in w.sftp.listdir_attr(posixpath.join(top, sub) if sub else top):
            rel = f"{sub}/{a.filename}" if sub else a.filename
            mode = a.st_mode or 0
            if stat.S_ISLNK(mode):
                raise RemediationError(f"{rel} is a symbolic link; CyberWatch never moves or follows links. Nothing "
                                       "was changed.", "symlink")
            if stat.S_ISDIR(mode):
                out.append((rel, True, 0, stat.S_IMODE(mode)))
                stack.append(rel)
            elif stat.S_ISREG(mode):
                total += a.st_size or 0
                out.append((rel, False, a.st_size or 0, stat.S_IMODE(mode)))
            else:
                raise RemediationError(f"{rel} is not a regular file or folder.", "special_file")
            if len(out) > s.remediation_max_files or total > s.remediation_max_archive_bytes:
                raise RemediationError("The folder is larger than CyberWatch archives automatically.", "too_large")
    return out


def _read_abs(w: Writer, path: str) -> bytes:
    st = _lstat(w, path)
    if st is None or not stat.S_ISREG(st.st_mode or 0):
        raise RemediationError(f"{path} is not a regular file.", "not_a_file")
    with w.sftp.open(path, "rb") as fh:
        return fh.read()


def _mkdirs(w: Writer, path: str, base: str) -> None:
    rel = posixpath.relpath(path, base)
    cur = base
    for part in ([] if rel == "." else rel.split("/")):
        cur = posixpath.join(cur, part)
        st = _lstat(w, cur)
        if st is None:
            w.sftp.mkdir(cur, 0o755)
        elif not stat.S_ISDIR(st.st_mode or 0) or stat.S_ISLNK(st.st_mode or 0):
            raise RemediationError(f"{cur} exists and is not a plain folder.", "write_failed")


def _write_tree(w: Writer, top: str, files: dict[str, bytes], modes: dict[str, int] | None = None,
                dirs: list[str] | None = None) -> None:
    if _lstat(w, top) is not None:
        raise RemediationError(f"{top} already exists.", "write_failed")
    parent = posixpath.dirname(top)
    if _lstat(w, parent) is None:
        _mkdirs(w, parent, posixpath.dirname(parent))
    w.sftp.mkdir(top, 0o755)
    for d in sorted(dirs or []):
        _mkdirs(w, posixpath.join(top, d), top)
    for rel in sorted(files):
        dest = posixpath.join(top, rel)
        _mkdirs(w, posixpath.dirname(dest), top)
        with w.sftp.open(dest, "wb") as fh:
            fh.write(files[rel])
        w.sftp.chmod(dest, (modes or {}).get(rel, 0o644))


def _rmtree(w: Writer, top: str) -> None:
    st = _lstat(w, top)
    if st is None:
        return
    if not stat.S_ISDIR(st.st_mode or 0):
        w.sftp.remove(top)
        return
    entries = _walk(w, top)
    for rel, is_dir, _, _ in entries:
        if not is_dir:
            w.sftp.remove(posixpath.join(top, rel))
    for rel, is_dir, _, _ in sorted(entries, key=lambda e: -e[0].count("/")):
        if is_dir:
            w.sftp.rmdir(posixpath.join(top, rel))
    w.sftp.rmdir(top)


def _manifest(w: Writer, top: str) -> dict[str, str]:
    return {rel: hashlib.sha256(_read_abs(w, posixpath.join(top, rel))).hexdigest()
            for rel, is_dir, _, _ in _walk(w, top) if not is_dir}


def _outer(w: Writer, name: str) -> str | None:
    """A folder outside the web root (quarantine or staging), or None if the login only reaches the web root."""
    return posixpath.join(w.outer_root, name) if w.quarantine_dir() else None


def _private_dir(w: Writer, path: str) -> None:
    st = _lstat(w, path)
    if st is None:
        w.sftp.mkdir(path, 0o700)
    elif not stat.S_ISDIR(st.st_mode or 0) or stat.S_ISLNK(st.st_mode or 0):
        raise RemediationError(f"{path} exists but is not a plain folder; nothing was changed.", "write_failed")


# ---------------------------------------------------------------- archive (encrypted, in CyberWatch storage)


def _archive(op: RemediationOperation, entries: dict[str, tuple[bytes | None, int]]) -> None:
    """``entries``: {path relative to the website root: (bytes or None for a folder, mode)}."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in sorted(entries):
            body, mode = entries[name]
            info = tarfile.TarInfo(name)
            info.mode = mode
            if body is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
    data = buf.getvalue()
    aad = CredentialVault.associated_data(op.tenant_id, op.id, "remediation_archive")
    blob = get_vault().encrypt(data, aad)
    key, _, _ = storage.put(op.tenant_id, "remediation_archive", "bin", blob.ciphertext)
    op.archive_key, op.archive_key_id, op.archive_nonce, op.archive_size = key, blob.key_id, blob.nonce, len(data)


def _unarchive(op: RemediationOperation) -> dict[str, tuple[bytes | None, int]]:
    ct = storage.get(op.tenant_id, op.archive_key)
    aad = CredentialVault.associated_data(op.tenant_id, op.id, "remediation_archive")
    data = get_vault().decrypt(EncryptedBlob(op.archive_key_id, op.archive_nonce, ct), aad)
    out: dict[str, tuple[bytes | None, int]] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar.getmembers():
            name = safe_rel(m.name)  # our own archive, still checked
            if m.isdir():
                out[name] = (None, m.mode)
            elif m.isfile():
                fh = tar.extractfile(m)
                out[name] = (fh.read() if fh else b"", m.mode)
    return out


def _snapshot(w: Writer, rel_dir: str) -> tuple[dict[str, tuple[bytes | None, int]], dict[str, str]]:
    top = w.abs(rel_dir)
    entries: dict[str, tuple[bytes | None, int]] = {rel_dir: (None, 0o755)}
    manifest: dict[str, str] = {}
    for rel, is_dir, _, mode in _walk(w, top):
        if is_dir:
            entries[f"{rel_dir}/{rel}"] = (None, mode or 0o755)
        else:
            body = _read_abs(w, posixpath.join(top, rel))
            entries[f"{rel_dir}/{rel}"] = (body, mode or 0o644)
            manifest[rel] = hashlib.sha256(body).hexdigest()
    return entries, manifest


def _tree_from_archive(entries: dict[str, tuple[bytes | None, int]], rel_dir: str):
    files, modes, dirs = {}, {}, []
    prefix = rel_dir + "/"
    for name, (body, mode) in entries.items():
        if not name.startswith(prefix):
            continue
        sub = name[len(prefix):]
        if body is None:
            dirs.append(sub)
        else:
            files[sub], modes[sub] = body, mode or 0o644
    return files, modes, dirs


# ---------------------------------------------------------------- execution


def _gate_binding(db: Session, op: RemediationOperation, website: Website, actor: AuditActor) -> None:
    """The change must still be exactly the approved one."""
    if expire_if_due(op):
        _audit(db, op, "expired", actor)
        raise OperationError("The approval has expired; ask the customer to approve again.", "approval_expired")
    if op.status != "approved":
        raise OperationError(f"This operation is {STATUS_LABELS.get(op.status, op.status).lower()}; only an approved "
                             "change can be executed.", "bad_state")
    if (op.approval or {}).get("proposal_hash") != op.proposal_hash:
        raise OperationError("The approval does not match this change.", "approval_mismatch")
    try:
        current = build_proposal(db, website, op.kind, _params(op))
    except OperationError as exc:
        current = None
        why = exc.message
    if current is None or _hash(current["binding"]) != op.proposal_hash:
        detail = why if current is None else _diff(op.proposal.get("binding", {}), current["binding"])
        op.status = "pending_approval" if current is not None else "failed"
        if current is not None:
            op.proposal, op.proposal_hash = _proposal_doc(db, website, op.kind, current), _hash(current["binding"])
            op.from_version = current["from_version"]
        op.approved_by = op.approved_at = op.approval_expires_at = None
        op.approval = {}
        _event(op, "material_change", "done", f"The website changed since approval ({detail}); the approval was "
                                              "withdrawn and the change needs approving again.")
        _audit(db, op, "approval_withdrawn", actor, outcome="failure", reason=detail[:300])
        raise OperationError(f"The website changed since the approval ({detail}). The approval was withdrawn; the "
                             "customer must approve the updated proposal.", "reapproval_required")
    policy = backups.policy_check(db, op.website_id, op.kind)
    if not policy.ok:
        raise OperationError(policy.reason, "backup_required")


def _diff(a: dict, b: dict) -> str:
    b = json.loads(json.dumps(b, default=str))
    keys = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    return ", ".join(f"{k} changed" for k in keys[:4]) or "details changed"


def _params(op: RemediationOperation) -> dict[str, Any]:
    b = (op.proposal or {}).get("binding", {})
    return {"slug": b.get("slug"), "root": b.get("root"), "product": b.get("product"),
            "target_version": b.get("target_version"), "folder": b.get("folder"),
            "files": [{"path": p, "sha256": s} for p, s in b.get("files", [])] if op.kind == "file_quarantine" else [],
            "source_operation_id": b.get("source")}


def execute(db: Session, op_id: uuid.UUID, *, user_id: uuid.UUID, actor: AuditActor) -> RemediationOperation:
    op = db.execute(select(RemediationOperation).where(RemediationOperation.id == op_id)
                    .with_for_update(nowait=True)).scalar_one_or_none()
    if op is None:
        raise OperationError("Unknown operation.", "not_found")
    website = db.get(Website, op.website_id)
    if user_id == op.approved_by:
        raise OperationError("The approver cannot also execute the change.", "separation_of_duties")
    _gate_binding(db, op, website, actor)
    cred = credential_for(db, website)
    op.status, op.executed_by, op.started_at = "executing", user_id, _now()
    _event(op, "started", "done", f"Started by {_name(db, user_id)}.")
    _audit(db, op, "started", actor)
    db.commit()  # visible as running; the row lock and the unique index stop a second run
    handler = HANDLERS[op.kind]
    changed = False
    try:
        with open_writer(cred, website_root(cred, website), cred.root_path) as w:
            def mark_changed() -> None:
                nonlocal changed
                changed = True
            try:
                handler(db, op, website, w, mark_changed)
            except Exception as exc:
                msg = exc.message if isinstance(exc, (RemediationError, OperationError, packages.PackageError)) \
                    else f"{type(exc).__name__}: {exc}"[:400]
                _event(op, "error", "failed", msg)
                if changed and op.kind == "purge":
                    op.status = "failed"
                    op.status_detail = f"{msg} Some quarantined items may already be deleted (see the events)."
                elif changed:
                    _event(op, "auto_rollback", "started", "Files had changed: rolling back automatically.")
                    _rollback_with(db, op, website, w)
                else:
                    op.status, op.status_detail = "failed", f"{msg} Nothing on the website was changed."
                raise
    except Exception as exc:  # noqa: BLE001 - recorded on the operation; the audit entry says what happened
        if op.status == "executing":
            msg = getattr(exc, "message", None) or f"{type(exc).__name__}: {exc}"[:400]
            op.status, op.status_detail = ("rollback_failed" if changed else "failed"), msg
        op.completed_at = _now()
        _audit(db, op, "failed" if op.status == "failed" else op.status, actor, outcome="failure",
               error=(op.status_detail or "")[:300])
        notify(db, op, f"exec-{op.status}", STATUS_LABELS.get(op.status, op.status), op.status_detail or "")
        db.commit()
        return op
    op.completed_at = _now()
    _audit(db, op, "executed", actor, db_upgrade=op.db_upgrade)
    if op.status == "awaiting_db_upgrade":
        notify(db, op, "db_upgrade", "Database upgrade needed", op.status_detail or DB_UPGRADE_STATUS)
    if op.kind != "purge":
        _rescan(db, website, user_id)
    db.commit()
    dispatch_pending(db)
    return op


def _rescan(db: Session, website: Website, user_id: uuid.UUID | None) -> None:
    from app.monitoring import jobs

    job, created = jobs.enqueue(db, tenant_id=website.tenant_id, job_type="file_scan", website_id=website.id,
                                trigger="manual", requested_by=user_id, commit=False)
    if created:
        db.info.setdefault("cw_remediation_dispatch", []).append(job)


def dispatch_pending(db: Session) -> None:
    """Send the verification scans queued by this session to the workers (after the commit that created them)."""
    from app.monitoring import jobs

    for job in db.info.pop("cw_remediation_dispatch", []):
        jobs.dispatch(job)


def _swap_aside(w: Writer, op: RemediationOperation, rel_dir: str, label: str) -> tuple[str, bool]:
    """Move a folder or file out of the way: outside the web root if possible (kept), else beside it (temporary)."""
    src = w.abs(rel_dir)
    q = _outer(w, QUARANTINE_DIR)
    if q:
        _private_dir(w, q)
        dest = posixpath.join(q, f"{op.reference}-{label}-{posixpath.basename(rel_dir)}")
        kept = True
    else:
        dest = posixpath.join(posixpath.dirname(src), f".{posixpath.basename(rel_dir)}.{op.reference}-{label}")
        kept = False
    if _lstat(w, dest) is not None:
        raise RemediationError(f"{dest} already exists; nothing was changed.", "write_failed")
    w.sftp.rename(src, dest)
    return dest, kept


def _handle_update(db: Session, op: RemediationOperation, website: Website, w: Writer, changed) -> None:
    from app.vulnintel import versions

    b = op.proposal["binding"]
    folder = b["folder"]
    _event(op, "download", "started", b["source"])
    pkg = packages.fetch(db, b["product"], b["slug"], b["target_version"])
    _event(op, "download", "done", f"{pkg.size} bytes, sha256 {pkg.sha256[:16]}…")
    _event(op, "integrity", "done", "Every file matches wordpress.org's published checksums."
           if pkg.integrity == "checksums_verified" else "Transport only (HTTPS from wordpress.org; no checksums).")
    _event(op, "archive_validation", "done", f"{len(pkg.files)} files; no traversal, links or oversize entries.")
    req = pkg.headers.get("requires at least")
    core = db.execute(select(SoftwareInstall).where(SoftwareInstall.website_id == website.id,
                                                    SoftwareInstall.product == vendor.CORE,
                                                    SoftwareInstall.root == b["root"])).scalar_one_or_none()
    if req and core and core.version and (versions.compare(core.version, req) or 0) < 0:
        raise OperationError(f"The new release needs WordPress {req}; the site runs {core.version}.", "incompatible")
    _event(op, "compatibility", "done", f"Requires WordPress {req or 'not stated'}"
           + (f", PHP {pkg.headers['requires php']} (not verifiable by CyberWatch)" if pkg.headers.get("requires php") else ""))

    entries, manifest = _snapshot(w, folder)
    old_files = {k[len(folder) + 1:]: v[0] for k, v in entries.items() if v[0] is not None}
    old_version = packages.main_headers(b["product"], old_files).get("version")
    if old_version and old_version != b["from_version"]:
        raise OperationError(f"The installed files are version {old_version}, not {b['from_version']}.", "stale")
    _archive(op, entries)
    op.before_state = {"folder": folder, "version": b["from_version"], "manifest": manifest,
                       "file_count": len(manifest)}
    _event(op, "original_recorded", "done", f"{len(manifest)} files archived (encrypted, {op.archive_size} bytes).")

    # Keep site-specific non-PHP files that are not part of the old official release (configuration, assets).
    official_old = packages.published_checksums(db, b["product"], b["slug"], b["from_version"]) or {}
    preserved, reported = {}, []
    if official_old:
        for rel, body in old_files.items():
            if rel in official_old or rel in pkg.files:
                continue
            if rel.endswith((".php", ".phtml", ".phar")) or "/." in f"/{rel}":
                reported.append(rel)
            else:
                preserved[rel] = body
    new_files = {**pkg.files, **preserved}
    db_need, db_why = packages.db_upgrade_need(old_files, pkg.files)

    staging_base = _outer(w, STAGING_DIR) or w.abs(f"{b['root']}wp-content/upgrade")
    if staging_base.startswith(w.root):
        _event(op, "staging", "warning", "No folder outside the web root is reachable; staging in wp-content/upgrade "
                                         "(as WordPress itself does).")
    _private_dir(w, staging_base)
    staging = posixpath.join(staging_base, f"{op.reference}-{b['slug']}")
    _write_tree(w, staging, new_files)
    staged = _manifest(w, staging)
    expect = {p: hashlib.sha256(x).hexdigest() for p, x in new_files.items()}
    if staged != expect:
        _rmtree(w, staging)
        raise RemediationError("The staged copy differs from the verified package.", "verify_failed")
    _event(op, "staged", "done", f"{len(new_files)} files staged and read back"
           + (f"; kept {len(preserved)} site-specific file(s)" if preserved else "")
           + (f"; {len(reported)} extra PHP file(s) not carried over: {', '.join(reported[:5])}" if reported else ""))

    previous, kept = _swap_aside(w, op, folder, "previous")
    changed()
    op.after_state = {"previous_location": previous, "previous_kept": kept, "staging": staging}
    w.sftp.rename(staging, w.abs(folder))
    _event(op, "replaced", "done", f"{folder} replaced; previous version moved to {previous}.")

    live = _manifest(w, w.abs(folder))
    if live != expect:
        raise RemediationError("The installed files differ from the verified package.", "verify_failed")
    head = packages.main_headers(b["product"], {k: _read_abs(w, posixpath.join(w.abs(folder), k))
                                                for k in live if "/" not in k and k.endswith((".php", ".css"))})
    if head.get("version") != b["target_version"]:
        raise RemediationError(f"The installed header says {head.get('version')!r}.", "verify_failed")
    _event(op, "read_back", "done", f"All {len(live)} files and the version header ({b['target_version']}) verified.")
    if not kept:
        _rmtree(w, previous)
        _event(op, "previous_removed", "done", "Previous folder removed from the web root (the encrypted archive "
                                               "is kept for rollback).")
    op.after_state = {**op.after_state, "manifest": live, "version": b["target_version"], "preserved": sorted(preserved),
                      "not_carried_over": reported}
    op.db_upgrade = db_need if db_need in ("required", "possible") else "not_detected"
    if op.db_upgrade in ("required", "possible"):
        op.status, op.status_detail = "awaiting_db_upgrade", f"{DB_UPGRADE_STATUS}. {db_why} Open WordPress admin " \
            "(Dashboard → Updates, or the plugin's own prompt) and run the database update, then confirm it here."
        _event(op, "db_upgrade", "waiting", db_why)
    else:
        op.status, op.status_detail = "verifying", f"Files installed. {db_why} Waiting for the verification scan."
        _event(op, "db_upgrade", "done", db_why)


def _handle_move_folder(db: Session, op: RemediationOperation, website: Website, w: Writer, changed) -> None:
    folder = op.proposal["binding"]["folder"]
    entries, manifest = _snapshot(w, folder)
    expected = {p[len(folder) + 1:]: s for p, s in op.proposal["binding"].get("files", [])}
    drift = sorted(k for k in expected if manifest.get(k) != expected[k])
    if drift:
        raise RemediationError(f"{len(drift)} file(s) changed since the scan (e.g. {drift[0]}); nothing was changed.",
                               "stale")
    _archive(op, entries)
    op.before_state = {"folder": folder, "manifest": manifest, "file_count": len(manifest)}
    _event(op, "original_recorded", "done", f"{len(manifest)} files archived (encrypted, {op.archive_size} bytes).")
    label = {"component_disable": "disabled", "component_remove": "removed"}.get(op.kind, "quarantined")
    dest, kept = _swap_aside(w, op, folder, label)
    changed()
    if not kept:
        if op.kind == "component_disable":
            _event(op, "moved", "warning", f"Renamed in place to {dest} (no folder outside the web root is reachable).")
        else:
            _rmtree(w, dest)
            dest = None
            _event(op, "moved", "done", "Removed from the server (no folder outside the web root is reachable); the "
                                        "encrypted archive is kept for rollback.")
    if dest and kept:
        _event(op, "moved", "done", f"Moved outside the web root to {dest}.")
    if w.exists(folder):
        raise RemediationError(f"{folder} is still present.", "verify_failed")
    op.after_state = {"moves": [{"path": folder, "kind": "dir", "location": dest}]}
    op.status, op.status_detail = "verifying", "Waiting for the verification scan."


def _handle_files(db: Session, op: RemediationOperation, website: Website, w: Writer, changed) -> None:
    files = op.proposal["binding"]["files"]
    entries, before = {}, {}
    for path, sha in files:
        body = w.read(path)
        if hashlib.sha256(body).hexdigest() != sha:
            raise RemediationError(f"{path} changed since the scan; nothing was changed.", "stale")
        entries[path] = (body, w.mode(path) or 0o644)
        before[path] = sha
    _archive(op, entries)
    op.before_state = {"manifest": before, "file_count": len(before)}
    _event(op, "original_recorded", "done", f"{len(before)} file(s) archived (encrypted).")
    qdir = w.quarantine_dir()
    moves = []
    for path, _ in files:
        if qdir:
            loc = w.move_out(path, qdir)
        else:
            w.remove(path)
            loc = None
        changed()
        moves.append({"path": path, "kind": "file", "location": loc})
        if w.exists(path):
            raise RemediationError(f"{path} is still present.", "verify_failed")
    op.after_state = {"moves": moves}
    _event(op, "quarantined", "done", f"{len(moves)} file(s) " + ("moved outside the web root." if qdir else
                                                                  "removed (encrypted copies kept)."))
    op.status, op.status_detail = "verifying", "Waiting for the verification scan."


def _handle_purge(db: Session, op: RemediationOperation, website: Website, w: Writer, changed) -> None:
    src = db.get(RemediationOperation, uuid.UUID(op.proposal["binding"]["source"]))
    allowed = posixpath.join(w.outer_root, QUARANTINE_DIR) + "/"
    deleted = []
    for m in (src.after_state or {}).get("moves", []):
        loc = m.get("location")
        if not loc:
            continue
        norm = posixpath.normpath(loc)
        if not norm.startswith(allowed):
            raise RemediationError(f"{loc} is not a CyberWatch quarantine location; nothing was deleted.", "bad_path")
        changed()
        _rmtree(w, norm)
        if _lstat(w, norm) is not None:
            raise RemediationError(f"{loc} is still present.", "verify_failed")
        deleted.append(norm)
    if src.archive_key:
        storage.delete(src.tenant_id, src.archive_key)
        src.archive_key = None
    src.rollback = {**(src.rollback or {}), "available": False, "purged": True, "purged_by": op.reference}
    op.after_state = {"deleted": deleted}
    _event(op, "purged", "done", f"{len(deleted)} quarantined item(s) and the encrypted archive permanently deleted.")
    op.status, op.status_detail = "resolved", "Permanently deleted and verified absent."
    op.verification = {"outcome": "resolved", "at": _now().isoformat(),
                       "checks": [{"label": "Items absent", "ok": True, "detail": f"{len(deleted)} item(s)"}]}


HANDLERS = {"plugin_update": _handle_update, "theme_update": _handle_update,
            "component_disable": _handle_move_folder, "component_remove": _handle_move_folder,
            "folder_quarantine": _handle_move_folder, "file_quarantine": _handle_files, "purge": _handle_purge}


# ---------------------------------------------------------------- rollback


def can_roll_back(op: RemediationOperation) -> tuple[bool, str]:
    if op.kind == "purge":
        return False, "Permanent deletion cannot be rolled back."
    if (op.rollback or {}).get("purged"):
        return False, "The quarantined items were permanently deleted."
    if op.status not in ("verifying", "awaiting_db_upgrade", "resolved", "partially_resolved", "still_vulnerable",
                         "threat_reappeared", "verification_failed", "rollback_failed", "interrupted"):
        return False, "Nothing has been changed that can be rolled back."
    if not op.archive_key:
        if (op.rollback or {}).get("archive_expired"):
            return False, f"The encrypted copy of the original was deleted after {ARCHIVE_DAYS} days."
        return False, "No archive of the original state is available."
    return True, ""


def rollback(db: Session, op_id: uuid.UUID, *, user_id: uuid.UUID, actor: AuditActor) -> RemediationOperation:
    op = db.execute(select(RemediationOperation).where(RemediationOperation.id == op_id)
                    .with_for_update(nowait=True)).scalar_one_or_none()
    if op is None:
        raise OperationError("Unknown operation.", "not_found")
    ok, why = can_roll_back(op)
    if not ok:
        raise OperationError(why, "bad_state")
    website = db.get(Website, op.website_id)
    cred = credential_for(db, website)
    op.status = "rolling_back"
    _event(op, "rollback", "started", f"Requested by {_name(db, user_id)}.")
    _audit(db, op, "rollback_started", actor)
    db.commit()
    try:
        with open_writer(cred, website_root(cred, website), cred.root_path) as w:
            _rollback_with(db, op, website, w)
    except (RemediationError, OSError, paramiko.SSHException, EOFError) as exc:
        if op.status == "rolling_back":
            _rollback_failed(op, website, getattr(exc, "message", None) or f"{type(exc).__name__}: {exc}"[:300])
    _audit(db, op, "rolled_back" if op.status == "rolled_back" else "rollback_failed", actor,
           outcome="success" if op.status == "rolled_back" else "failure")
    if op.status == "rollback_failed":
        notify(db, op, "rollback_failed", "Rollback failed: urgent attention", op.status_detail or "")
    _rescan(db, website, user_id)
    db.commit()
    dispatch_pending(db)
    return op


def _rollback_failed(op: RemediationOperation, website: Website, msg: str) -> None:
    done = (op.rollback or {}).get("restored") or []
    if done:
        msg = f"{msg} Partial rollback: {len(done)} item(s) were restored ({', '.join(done[:5])}); the rest were not."
    op.status, op.status_detail = "rollback_failed", f"Rollback failed: {msg}"
    op.rollback = {**(op.rollback or {}), "ok": False, "error": msg, "at": _now().isoformat(),
                   "recovery_steps": [
                       f"Treat {website.hostname} as needing urgent manual attention.",
                       "Download CyberWatch's encrypted archive of the original state from this operation (staff) or "
                       "restore the affected folder/files from the website's own backup.",
                       *([f"The previous copy may still be on the server at {loc}." for loc in
                          [(op.after_state or {}).get("previous_location")] +
                          [m.get("location") for m in (op.after_state or {}).get("moves", [])] if loc]),
                       "After restoring, run a scan and confirm the files match the archived fingerprints.",
                   ]}
    _event(op, "rollback", "failed", msg)


def _rollback_with(db: Session, op: RemediationOperation, website: Website, w: Writer) -> None:
    """Put the original state back and verify it file by file. Sets rolled_back or rollback_failed."""
    try:
        before = op.before_state or {}
        if op.kind in ("plugin_update", "theme_update"):
            folder = before["folder"]
            prev = (op.after_state or {}).get("previous_location")
            aside, kept = _swap_aside(w, op, folder, "rolled-back") if w.exists(folder) else (None, False)
            if prev and _lstat(w, prev) is not None:
                w.sftp.rename(prev, w.abs(folder))
            else:
                files, modes, dirs = _tree_from_archive(_unarchive(op), folder)
                _write_tree(w, w.abs(folder), files, modes, dirs)
            if aside and not kept:
                _rmtree(w, aside)
            restored = _manifest(w, w.abs(folder))
            if restored != before.get("manifest"):
                raise RemediationError("The restored folder does not match the archived fingerprints.",
                                       "verify_failed")
            detail = f"{folder} restored to {before.get('version')}; {len(restored)} files verified."
        elif op.kind == "file_quarantine":
            archive = _unarchive(op)
            restored: list[str] = []
            op.rollback = {**(op.rollback or {}), "restored": restored}
            for m in (op.after_state or {}).get("moves", []):
                path = m["path"]
                if w.exists(path):
                    raise RemediationError(f"{path} exists again on the server; restore refused to avoid "
                                           "overwriting it.", "conflict")
                body, mode = archive[path]
                w.write_atomic(path, body, mode & 0o777)
                if m.get("location") and _lstat(w, m["location"]) is not None:
                    w.sftp.remove(m["location"])
                restored.append(path)
                op.rollback = {**op.rollback, "restored": list(restored)}
            for path, sha in before.get("manifest", {}).items():
                if hashlib.sha256(w.read(path)).hexdigest() != sha:
                    raise RemediationError(f"{path} does not match its archived fingerprint.", "verify_failed")
            detail = f"{len(before.get('manifest', {}))} file(s) restored and verified."
        else:
            folder = before["folder"]
            if w.exists(folder):
                raise RemediationError(f"{folder} exists again on the server; restore refused to avoid overwriting "
                                       "it.", "conflict")
            loc = next((m.get("location") for m in (op.after_state or {}).get("moves", [])), None)
            if loc and _lstat(w, loc) is not None:
                w.sftp.rename(loc, w.abs(folder))
            else:
                files, modes, dirs = _tree_from_archive(_unarchive(op), folder)
                _write_tree(w, w.abs(folder), files, modes, dirs)
            restored = _manifest(w, w.abs(folder))
            if restored != before.get("manifest"):
                raise RemediationError("The restored folder does not match the archived fingerprints.",
                                       "verify_failed")
            detail = f"{folder} restored; {len(restored)} files verified." + (
                " Reactivate the plugin in WordPress admin if needed." if op.kind != "folder_quarantine" else "")
    except (RemediationError, OSError, KeyError, paramiko.SSHException, EOFError) as exc:
        _rollback_failed(op, website, getattr(exc, "message", None) or f"{type(exc).__name__}: {exc}"[:300])
        return
    op.status, op.status_detail = "rolled_back", detail
    op.rollback = {**(op.rollback or {}), "ok": True, "at": _now().isoformat(), "detail": detail,
                   "post_scan": "pending"}
    op.verification = {**(op.verification or {}), "outcome": "rolled_back"}
    _event(op, "rollback", "done", detail)


# ---------------------------------------------------------------- database upgrade confirmation


def confirm_db_upgrade(db: Session, op: RemediationOperation, *, user_id: uuid.UUID, actor: AuditActor) -> None:
    if op.status != "awaiting_db_upgrade":
        raise OperationError("This operation is not waiting for a database upgrade.", "bad_state")
    op.db_upgrade, op.db_upgrade_confirmed_by, op.db_upgrade_confirmed_at = "confirmed", user_id, _now()
    op.status, op.status_detail = "verifying", "Database upgrade confirmed by the customer; waiting for the " \
                                               "verification scan."
    _event(op, "db_upgrade", "done", f"Confirmed completed in WordPress by {_name(db, user_id)} (self-reported).")
    _audit(db, op, "db_upgrade_confirmed", actor)
    _rescan(db, db.get(Website, op.website_id), user_id)


# ---------------------------------------------------------------- verification after the next scan


def verify_after_scan(db: Session, website: Website) -> list[RemediationOperation]:
    done = []
    ops = db.execute(select(RemediationOperation).where(
        RemediationOperation.website_id == website.id,
        or_(RemediationOperation.status == "verifying",
            RemediationOperation.status.in_(("resolved", "partially_resolved", "rolled_back"))))).scalars().all()
    for op in ops:
        if op.status == "rolled_back":
            if (op.rollback or {}).get("post_scan") == "pending":
                _evaluate_rollback(db, op, website)
                done.append(op)
            continue
        if op.status == "verifying":
            _evaluate(db, op, website)
            done.append(op)
        elif op.kind in ("component_remove", "file_quarantine", "folder_quarantine", "component_disable") and \
                op.completed_at and op.completed_at > _now() - timedelta(days=30):
            back = _reappeared(db, op, website)
            if back:
                op.status, op.status_detail = "threat_reappeared", f"Back on the website after removal: {back}."
                op.verification = {**(op.verification or {}), "outcome": "threat_reappeared",
                                   "at": _now().isoformat()}
                _event(op, "threat_reappeared", "done", back)
                _audit(db, op, "threat_reappeared", AuditActor(actor_type="system"), outcome="failure")
                done.append(op)
    return done


def verify_after_scan_safely(db: Session, website: Website) -> None:
    import structlog

    try:
        with db.begin_nested():
            verify_after_scan(db, website)
    except Exception as exc:  # noqa: BLE001 - a verification problem never fails the scan
        structlog.get_logger().error("remediation_verify_failed", website=str(website.id),
                                     error=f"{type(exc).__name__}: {exc}")


def _public_paths(op: RemediationOperation) -> list[str]:
    """Web paths of removed PHP and other files worth requesting (folders: their PHP files)."""
    before = op.before_state or {}
    folder = before.get("folder")
    names = [f"{folder}/{p}" for p in before.get("manifest", {})] if folder else list(before.get("manifest", {}))
    return sorted(p for p in names if p.endswith((".php", ".phtml", ".phar", ".html", ".js")))


def _evaluate_rollback(db: Session, op: RemediationOperation, website: Website) -> None:
    """After a rollback, the next scan must see the original version and the website must respond."""
    checks = []
    attention = False
    if op.kind in ("plugin_update", "theme_update"):
        b = op.proposal["binding"]
        inst = _install(db, website, b["product"], b["slug"], b["root"])
        seen = inst.version if inst else None
        ok = seen == (op.before_state or {}).get("version")
        checks.append({"label": "Original version restored", "ok": ok, "detail": f"scan sees {seen or 'nothing'}"})
        if not ok:
            _rollback_failed(op, website, f"the scan sees version {seen or 'nothing'}, not "
                                          f"{(op.before_state or {}).get('version')}.")
    try:
        state, detail = probe_availability(website.url)
    except Exception as exc:  # noqa: BLE001
        state, detail = "error", type(exc).__name__
    up = state in ("up", "degraded")
    checks.append({"label": "Website responds", "ok": up, "detail": f"{state} ({detail})"})
    attention = not up or op.status == "rollback_failed"
    op.rollback = {**(op.rollback or {}), "post_scan": "done", "post_checks": checks, "attention": attention,
                   "post_scan_at": _now().isoformat()}
    _event(op, "rollback_verified", "done" if not attention else "warning",
           "; ".join(f"{c['label']}: {c['detail']}" for c in checks))
    _audit(db, op, "rollback_verified", AuditActor(actor_type="system"),
           outcome="success" if not attention else "failure")
    if attention:
        notify(db, op, "rollback_attention", "Website needs attention after rollback",
               "; ".join(f"{c['label']}: {c['detail']}" for c in checks))


def _reappeared(db: Session, op: RemediationOperation, website: Website) -> str | None:
    folder = (op.before_state or {}).get("folder")
    if folder:
        present = _present(db, website, prefix=folder)
        return f"{folder} ({len(present)} files)" if present else None
    paths = list((op.before_state or {}).get("manifest", {}))
    back = [i.path for i in _present(db, website, paths=paths)]
    return ", ".join(back[:5]) if back else None


def _evaluate(db: Session, op: RemediationOperation, website: Website) -> None:
    checks: list[dict[str, Any]] = []
    outcome = "resolved"
    if op.kind in ("plugin_update", "theme_update"):
        b = op.proposal["binding"]
        inst = _install(db, website, b["product"], b["slug"], b["root"])
        seen = inst.version if inst else None
        ok = seen == b["target_version"]
        checks.append({"label": "Installed version", "ok": ok, "detail": f"scan sees {seen or 'nothing'}"})
        if not ok:
            outcome = "verification_failed"
        ids = [uuid.UUID(i) for i in op.finding_ids]
        if ids:
            rows = db.execute(select(VulnerabilityFinding).where(VulnerabilityFinding.id.in_(ids))).scalars().all()
            still = [f for f in rows if f.status == "open"]
            checks.append({"label": "Targeted vulnerabilities", "ok": not still,
                           "detail": f"{len(rows) - len(still)} of {len(rows)} no longer apply"})
            if ok and still:
                outcome = "still_vulnerable" if len(still) == len(rows) else "partially_resolved"
        db_ok = op.db_upgrade in ("not_detected", "not_applicable", "confirmed")
        checks.append({"label": "Database upgrade", "ok": db_ok, "detail": op.db_upgrade})
    else:
        back = _reappeared(db, op, website)
        checks.append({"label": "Removed items absent from the scan", "ok": back is None, "detail": back or "absent"})
        if back:
            outcome = "threat_reappeared"
        exposed = []
        for path in _public_paths(op)[:10]:
            ok, detail = probe_absent(f"{website.url.rstrip('/')}/{path}")
            if not ok:
                exposed.append(f"{path} ({detail})")
        checks.append({"label": "Removed files not reachable from the web", "ok": not exposed,
                       "detail": ", ".join(exposed) if exposed else f"checked {min(len(_public_paths(op)), 10)}"})
        if exposed and outcome == "resolved":
            outcome = "verification_failed"
    try:
        state, detail = probe_availability(website.url)
    except Exception as exc:  # noqa: BLE001
        state, detail = "error", type(exc).__name__
    up = state in ("up", "degraded")
    checks.append({"label": "Website responds", "ok": up, "detail": f"{state} ({detail})"})
    if not up and outcome in ("resolved", "partially_resolved"):
        outcome = "verification_failed"
    op.status = outcome
    op.status_detail = OUTCOMES[outcome] + ("" if outcome != "verification_failed" else
                                            ": review the checks; roll back if the website is not working.")
    op.verification = {"outcome": outcome, "at": _now().isoformat(), "checks": checks}
    _event(op, "verified", "done" if outcome == "resolved" else "warning", OUTCOMES[outcome])
    _audit(db, op, "verified", AuditActor(actor_type="system"),
           outcome="success" if outcome == "resolved" else "failure", result=outcome)
    notify(db, op, f"verified-{outcome}", OUTCOMES[outcome],
           "; ".join(f"{c['label']}: {c['detail']}" for c in checks))


# ---------------------------------------------------------------- views


def op_dict(db: Session, op: RemediationOperation, detail: bool = False) -> dict[str, Any]:
    expire_if_due(op)
    p = op.proposal or {}
    out = {
        "id": str(op.id), "reference": op.reference, "kind": op.kind, "operation": p.get("operation"),
        "risk": op.risk, "status": op.status, "status_label": STATUS_LABELS.get(op.status, op.status),
        "status_detail": op.status_detail, "website": p.get("website"), "organisation": p.get("organisation"),
        "component": op.component, "from_version": op.from_version, "target_version": op.target_version,
        "severity": p.get("severity"), "file_count": p.get("file_count", 0),
        "requested_by": _name(db, op.requested_by), "requested_at": op.requested_at,
        "approved_by": _name(db, op.approved_by), "approved_at": op.approved_at,
        "approval_expires_at": op.approval_expires_at, "completed_at": op.completed_at,
        "ticket_id": str(op.ticket_id) if op.ticket_id else None, "db_upgrade": op.db_upgrade,
        "outcome": (op.verification or {}).get("outcome"),
        "attention": op.status in ATTENTION or bool((op.rollback or {}).get("attention")),
    }
    if detail:
        ok, why = can_roll_back(op)
        bv = db.get(backups.BackupVerification, op.backup_verification_id) if op.backup_verification_id else None
        out.update({
            "proposal": {k: v for k, v in p.items() if k != "binding"}, "proposal_hash": op.proposal_hash,
            "backup": backups.as_dict(bv), "backup_policy": backups.POLICY.get(op.kind),
            "current_backup": backups.as_dict(backups.policy_check(db, op.website_id, op.kind).evidence),
            "events": op.events, "verification": op.verification, "rollback": op.rollback,
            "before": {k: v for k, v in (op.before_state or {}).items() if k != "manifest"},
            "after": {k: v for k, v in (op.after_state or {}).items() if k != "manifest"},
            "can_roll_back": ok, "rollback_unavailable_reason": why or None,
            "decision_note": op.decision_note, "decided_by": _name(db, op.decided_by), "decided_at": op.decided_at,
            "executed_by": _name(db, op.executed_by), "started_at": op.started_at,
        })
    return out


def listing(db: Session, *, tenant_id: uuid.UUID | None = None, website_id: uuid.UUID | None = None,
            status: str | None = None, kind: str | None = None, risk: str | None = None,
            ticket_id: uuid.UUID | None = None, component: str | None = None, severity: str | None = None,
            user_id: uuid.UUID | None = None, date_from=None, date_to=None,
            limit: int = 200) -> list[RemediationOperation]:
    q = select(RemediationOperation)
    if component:
        like = "%" + component.lower().replace("\\", "").replace("%", "").replace("_", "\\_") + "%"
        q = q.where(or_(RemediationOperation.component["slug"].astext.ilike(like),
                        RemediationOperation.component["name"].astext.ilike(like),
                        RemediationOperation.component["folder"].astext.ilike(like)))
    if severity:
        q = q.where(RemediationOperation.proposal["severity"].astext == severity.lower())
    if user_id:
        q = q.where(or_(RemediationOperation.requested_by == user_id, RemediationOperation.approved_by == user_id,
                        RemediationOperation.executed_by == user_id, RemediationOperation.decided_by == user_id))
    if date_from:
        q = q.where(RemediationOperation.created_at >= date_from)
    if date_to:
        q = q.where(RemediationOperation.created_at <= date_to)
    for col, val in ((RemediationOperation.tenant_id, tenant_id), (RemediationOperation.website_id, website_id),
                     (RemediationOperation.kind, kind), (RemediationOperation.risk, risk),
                     (RemediationOperation.ticket_id, ticket_id)):
        if val is not None:
            q = q.where(col == val)
    if status == "open":
        q = q.where(RemediationOperation.status.in_(OPEN))
    elif status == "attention":
        q = q.where(RemediationOperation.status.in_(ATTENTION))
    elif status:
        q = q.where(RemediationOperation.status == status)
    return list(db.execute(q.order_by(RemediationOperation.created_at.desc()).limit(limit)).scalars())


def counts(ops: list[RemediationOperation]) -> dict[str, int]:
    c = {"awaiting_approval": 0, "approved": 0, "running": 0, "awaiting_db_upgrade": 0, "resolved": 0,
         "failed": 0, "needs_attention": 0, "rollbacks": 0, "rolled_back": 0, "websites_attention": 0,
         "total": len(ops)}
    sites: set = set()
    for op in ops:
        if op.status in OPEN:
            c["awaiting_approval"] += 1
        elif op.status == "approved":
            c["approved"] += 1
        elif op.status in ("executing", "verifying", "rolling_back"):
            c["running"] += 1
        elif op.status == "awaiting_db_upgrade":
            c["awaiting_db_upgrade"] += 1
        elif op.status == "resolved":
            c["resolved"] += 1
        if op.status in ("failed", "rollback_failed", "interrupted"):
            c["failed"] += 1
        if op.status in ("rolled_back", "rollback_failed", "rolling_back"):
            c["rollbacks"] += 1
        if op.status == "rolled_back":
            c["rolled_back"] += 1
        if op.status in ATTENTION or (op.rollback or {}).get("attention"):
            c["needs_attention"] += 1
            sites.add(op.website_id)
    c["websites_attention"] = len(sites)
    return c


def export_csv(db: Session, ops: list[RemediationOperation]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["reference", "website", "operation", "component", "from_version", "target_version", "risk",
                 "status", "outcome", "requested_by", "requested_at", "approved_by", "approved_at", "completed_at",
                 "proposal_hash"])
    for op in ops:
        p = op.proposal or {}
        comp = (op.component or {}).get("slug") or (op.component or {}).get("folder") or f"{p.get('file_count', 0)} files"
        row = [op.reference, (p.get("website") or {}).get("hostname"), p.get("operation"), comp, op.from_version,
               op.target_version, op.risk, op.status, (op.verification or {}).get("outcome"),
               _name(db, op.requested_by), op.requested_at, _name(db, op.approved_by), op.approved_at,
               op.completed_at, op.proposal_hash]
        # Spreadsheet formula injection: neutralise cells that start with a formula character.
        wr.writerow(["'" + str(v) if isinstance(v, str) and v[:1] in "=+-@\t\r" else v for v in row])
    return buf.getvalue()


def update_candidates(db: Session, website: Website) -> list[dict[str, Any]]:
    """Components with open vulnerabilities and a fixed release: what an engineer may propose to update."""
    from app.vulnintel import versions

    out = []
    for inst in db.execute(select(SoftwareInstall).where(SoftwareInstall.website_id == website.id,
                                                         SoftwareInstall.product.in_((vendor.PLUGIN, vendor.THEME)))
                           ).scalars():
        findings = _open_findings(db, website, inst.product, inst.slug, inst.root)
        if not findings and inst.classification != "outdated":
            continue
        fix = versions.fix_for(inst.version, [p for f in findings for p in (f.patched_versions or [])])
        target = fix if fix and inst.latest_version and (versions.compare(inst.latest_version, fix) or 0) < 0 \
            else (inst.latest_version or fix)
        kind = "plugin" if inst.product == vendor.PLUGIN else "theme"
        rel = db.execute(select(ComponentRelease).where(ComponentRelease.component_type == kind,
                                                        ComponentRelease.slug == inst.slug)).scalar_one_or_none()
        manual = inst.slug.endswith("-pro") or (rel is not None and rel.status == "not_found")
        out.append({"product": inst.product, "slug": inst.slug, "root": inst.root, "name": inst.name or inst.slug,
                    "installed": inst.version, "fix_version": fix, "latest": inst.latest_version,
                    "suggested_target": target, "open_findings": len(findings), "manual_only": manual,
                    "kind": "plugin_update" if inst.product == vendor.PLUGIN else "theme_update"})
    return out


# ---------------------------------------------------------------- maintenance (beat)


def recover_interrupted(db: Session) -> int:
    """An operation still 'executing' or 'rolling back' long after it started was interrupted (worker restart,
    power cut). Its files may be half changed: flag it, with the way back, instead of leaving it 'running'."""
    n = 0
    cutoff = _now() - STALE_AFTER
    for op in db.execute(select(RemediationOperation).where(
            RemediationOperation.status.in_(("executing", "rolling_back")),
            RemediationOperation.updated_at < cutoff)).scalars():
        was = op.status
        op.status = "interrupted"
        op.status_detail = (f"The change stopped while {'executing' if was == 'executing' else 'rolling back'} "
                            "(the server restarted or lost the connection). Files may be partly changed: review the "
                            "progress below, then roll back" + (" (an encrypted copy of the original is kept)."
                                                                if op.archive_key else "."))
        op.rollback = {**(op.rollback or {}), "recovery_steps": [
            "Review the last progress step to see how far the change got.",
            "Roll back to restore the archived original state (verified file by file)." if op.archive_key else
            "No archive was taken yet: nothing had been changed before the interruption, or restore from backup.",
            "Run a scan afterwards and check the website."]}
        _event(op, "interrupted", "failed", op.status_detail)
        _audit(db, op, "interrupted", AuditActor(actor_type="system"), outcome="failure", was=was)
        notify(db, op, "interrupted", "Change interrupted: needs attention", op.status_detail)
        n += 1
    return n


def prune_archives(db: Session) -> int:
    """Encrypted originals are kept for rollback for ARCHIVE_DAYS after completion, then deleted (the record of the
    change stays; rollback from CyberWatch's copy is no longer possible)."""
    n = 0
    for op in db.execute(select(RemediationOperation).where(
            RemediationOperation.archive_key.is_not(None),
            RemediationOperation.completed_at < _now() - timedelta(days=ARCHIVE_DAYS))).scalars():
        storage.delete(op.tenant_id, op.archive_key)
        op.archive_key, op.archive_nonce = None, None
        op.rollback = {**(op.rollback or {}), "available": False, "archive_expired": True}
        n += 1
    return n
