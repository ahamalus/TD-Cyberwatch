"""Backup evidence for controlled remediation (Phase B).

A destructive change (update, disable, remove, quarantine, purge) is only approved when there is recent evidence that
the website can be recovered without CyberWatch. Evidence comes from two places, and each check records exactly what
it established; nothing here ever claims more than that:

* **cPanel** (``Backup::list_backups`` over the account's read-only cPanel API token). A listed backup is
  ``exists``; a listing that also gives a date and a size is ``metadata_verified``. CyberWatch cannot open a cPanel
  backup, so it never reports ``integrity_verified`` or ``restore_tested`` from the API. If the API is unavailable the
  result is ``unavailable``; if it answers but lists nothing, ``failed``.
* **The owner** confirms, in their own words, that a backup exists (date, type, location). It is recorded as
  ``owner_confirmed`` and always shown as *self-attested*. A restore test the owner reports is ``restore_tested``,
  also self-attested.

``policy_check`` decides whether the evidence on file is enough for an operation. There is no override.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.base import utcnow
from app.models import BackupVerification, HostingAccount, Website
from app.services.audit import AuditActor, record

LEVELS = {
    "exists": "Backup exists (listed by the host, details not confirmed)",
    "metadata_verified": "Metadata verified (date and size confirmed by the host)",
    "integrity_verified": "Integrity verified",
    "restore_tested": "Restore tested",
    "owner_confirmed": "Owner confirmed (self-attested)",
    "unavailable": "Unavailable (the host could not be asked)",
    "failed": "Verification failed (no usable backup found)",
}
# Levels that count as evidence for a destructive change.
SUFFICIENT = ("metadata_verified", "integrity_verified", "restore_tested", "owner_confirmed")

# What each kind of operation needs before it can be approved (shown to approvers; enforced in remediation_ops).
POLICY: dict[str, dict[str, Any]] = {
    "scan": {"backup": False, "approval": False, "label": "Scan, investigation, comparison"},
    "plugin_update": {"backup": True, "approval": True, "label": "Update a plugin"},
    "theme_update": {"backup": True, "approval": True, "label": "Update a theme"},
    "component_disable": {"backup": True, "approval": True, "label": "Disable a plugin or theme"},
    "component_remove": {"backup": True, "approval": True, "label": "Remove a plugin or theme (to quarantine)"},
    "file_quarantine": {"backup": True, "approval": True, "label": "Quarantine files"},
    "folder_quarantine": {"backup": True, "approval": True, "rollback_plan": True,
                          "label": "Quarantine a folder (bulk)"},
    "purge": {"backup": True, "approval": True, "extra_confirmation": True,
              "label": "Permanently delete quarantined items"},
    "database_change": {"backup": True, "approval": True, "automatic": False,
                        "label": "Database changes (guided manual work only; never automatic)"},
}


class BackupError(Exception):
    def __init__(self, message: str, code: str = "backup_error"):
        super().__init__(message)
        self.message, self.code = message, code


@dataclass
class PolicyResult:
    ok: bool
    reason: str
    evidence: BackupVerification | None


def latest(db: Session, website_id: uuid.UUID) -> list[BackupVerification]:
    return list(db.execute(select(BackupVerification).where(BackupVerification.website_id == website_id)
                           .order_by(BackupVerification.created_at.desc()).limit(20)).scalars())


def _fresh(v: BackupVerification, now: datetime) -> bool:
    limit = timedelta(hours=get_settings().remediation_backup_max_age_hours)
    when = v.backup_at or v.created_at
    return v.created_at > now - limit and when > now - limit


def policy_check(db: Session, website_id: uuid.UUID, kind: str) -> PolicyResult:
    """Is there enough backup evidence on file for ``kind``? The best fresh, sufficient piece of evidence is
    returned so the approval can be bound to it."""
    rule = POLICY.get(kind)
    if rule is None or rule.get("automatic") is False:
        return PolicyResult(False, "This kind of change is not performed automatically.", None)
    if not rule["backup"]:
        return PolicyResult(True, "No backup needed.", None)
    now = utcnow()
    rows = latest(db, website_id)
    rank = {lvl: i for i, lvl in enumerate(("restore_tested", "integrity_verified", "metadata_verified",
                                             "owner_confirmed"))}
    # The host's latest answer supersedes its earlier ones (a backup listed yesterday may have been rotated away);
    # owner confirmations stand on their own.
    latest_cpanel = next((v for v in rows if v.method == "cpanel"), None)
    usable = [v for v in rows if v.method != "cpanel" or v is latest_cpanel]
    good = sorted((v for v in usable if v.level in SUFFICIENT and _fresh(v, now)), key=lambda v: rank[v.level])
    if good:
        return PolicyResult(True, LEVELS[good[0].level], good[0])
    hours = get_settings().remediation_backup_max_age_hours
    if rows and rows[0].level in ("exists", "unavailable", "failed"):
        why = f"The latest check found: {LEVELS[rows[0].level]}."
    elif rows:
        why = f"The backup evidence on file is older than {hours} hours."
    else:
        why = "There is no backup evidence on file."
    return PolicyResult(False, f"{why} Ask the website owner to confirm a backup made in the last {hours} hours "
                               "(or check cPanel backups) before this change can be approved.", None)


# ---------------------------------------------------------------- cPanel


def _parse_backups(data: Any) -> list[dict[str, Any]]:
    """cPanel answers differ between versions: a list of date strings, or a list of objects. Anything else is
    ignored (never guessed)."""
    out: list[dict[str, Any]] = []
    if isinstance(data, dict):
        data = data.get("backups") or data.get("data") or []
    if not isinstance(data, list):
        return out
    for item in data[:200]:
        if isinstance(item, str):
            out.append({"date": item, "size": None, "type": None, "status": None})
        elif isinstance(item, dict):
            date = item.get("date") or item.get("backup_date") or item.get("backupdate") or item.get("time")
            size = item.get("size") or item.get("bytes") or item.get("backup_size")
            try:
                size = int(size) if size not in (None, "") else None
            except (TypeError, ValueError):
                size = None
            out.append({"date": str(date) if date else None, "size": size,
                        "type": str(item.get("type") or item.get("backup_type") or "")[:80] or None,
                        "status": str(item.get("status") or "")[:80] or None,
                        "location": str(item.get("path") or item.get("location") or "")[:500] or None})
    return out


def _when(text: str | None) -> datetime | None:
    if not text:
        return None
    t = text.strip()
    if t.isdigit():
        try:
            return datetime.fromtimestamp(int(t), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    try:
        d = datetime.fromisoformat(t.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def check_cpanel(db: Session, website: Website, actor: AuditActor, user_id: uuid.UUID | None) -> BackupVerification:
    """Ask cPanel which backups exist for the account and record exactly what it said."""
    from app.connectors.base import ConnectorError
    from app.connectors.registry import build_connector
    from app.models import ConnectorDefinition, HostingCredential

    acct = db.get(HostingAccount, website.hosting_account_id) if website.hosting_account_id else None
    v = BackupVerification(id=uuid.uuid4(), tenant_id=website.tenant_id, website_id=website.id, method="cpanel",
                           level="unavailable", created_by=user_id, created_at=utcnow(), meta={})
    if acct is None or acct.connector_type != "cpanel_uapi":
        v.detail = "This website's hosting is not connected through the cPanel API, so backups cannot be listed."
    else:
        cred = db.execute(select(HostingCredential).where(
            HostingCredential.hosting_account_id == acct.id)).scalar_one_or_none()
        try:
            conn = build_connector(acct, cred, db.get(ConnectorDefinition, acct.connector_type))
            data = conn._client().call("Backup", "list_backups", {})
            items = _parse_backups(data)
            v.meta = {"listed": len(items), "items": items[:10]}
            dated = [(i, _when(i["date"])) for i in items]
            dated = [(i, d) for i, d in dated if d is not None]
            if not items:
                v.level, v.detail = "failed", "cPanel answered but lists no backups for this account."
            else:
                best, when = max(dated, key=lambda x: x[1]) if dated else (items[0], None)
                v.backup_at, v.size_bytes = when, best.get("size")
                v.backup_type, v.location, v.source_status = best.get("type"), best.get("location"), best.get("status")
                if when and best.get("size"):
                    v.level = "metadata_verified"
                    v.detail = (f"cPanel lists {len(items)} backup(s); the latest is dated {when:%Y-%m-%d} "
                                f"({best['size']} bytes). CyberWatch cannot open cPanel backups, so their "
                                "contents and restorability are not verified.")
                else:
                    v.level = "exists"
                    v.detail = (f"cPanel lists {len(items)} backup(s) but does not report "
                                f"{'a size' if when else 'a usable date'}; this is not enough to rely on.")
        except ConnectorError as exc:
            v.level, v.detail = "unavailable", f"cPanel backups could not be listed: {exc.message}"
        except Exception as exc:  # noqa: BLE001 - recorded, never raised
            v.level, v.detail = "unavailable", f"cPanel backups could not be listed ({type(exc).__name__})."
    db.add(v)
    db.flush()
    record(db, "remediation.backup_checked", actor=actor, tenant_id=website.tenant_id, target_type="website",
           target_id=website.id, outcome="success" if v.level in SUFFICIENT else "failure",
           details={"method": "cpanel", "level": v.level, "verification_id": str(v.id)})
    return v


# ---------------------------------------------------------------- owner confirmation


def confirm_by_owner(db: Session, website: Website, *, backup_at: datetime, backup_type: str, location: str,
                     statement: str, restore_tested: bool, actor: AuditActor, user_id: uuid.UUID) -> BackupVerification:
    now = utcnow()
    if backup_at.tzinfo is None:
        raise BackupError("Give the backup date with a time zone.", "bad_request")
    if backup_at > now + timedelta(minutes=10):
        raise BackupError("The backup date is in the future.", "bad_request")
    v = BackupVerification(id=uuid.uuid4(), tenant_id=website.tenant_id, website_id=website.id,
                           method="restore_test" if restore_tested else "owner",
                           level="restore_tested" if restore_tested else "owner_confirmed",
                           backup_at=backup_at, backup_type=backup_type[:80], location=location[:500],
                           statement=statement[:2000], created_by=user_id, created_at=now,
                           meta={"self_attested": True},
                           detail="Confirmed by the website owner (self-attested; CyberWatch has not inspected it).")
    db.add(v)
    db.flush()
    record(db, "remediation.backup_confirmed", actor=actor, tenant_id=website.tenant_id, target_type="website",
           target_id=website.id, details={"level": v.level, "backup_at": backup_at.isoformat(),
                                          "backup_type": v.backup_type, "verification_id": str(v.id)})
    return v


def as_dict(v: BackupVerification | None) -> dict[str, Any] | None:
    if v is None:
        return None
    now = utcnow()
    return {"id": str(v.id), "method": v.method, "level": v.level, "level_label": LEVELS.get(v.level, v.level),
            "sufficient": v.level in SUFFICIENT, "fresh": _fresh(v, now),
            "self_attested": v.method in ("owner", "restore_test"),
            "backup_at": v.backup_at, "backup_type": v.backup_type, "location": v.location,
            "size_bytes": v.size_bytes, "detail": v.detail, "statement": v.statement, "created_at": v.created_at}
