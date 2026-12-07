"""Controlled remediation (Phase B) API.

Tenant side (``/tenants/{tid}/remediation``): the Remediation Approval Centre. Everyone with ``remediation:read``
sees proposals, history and backup evidence; owners, admins and security leads (``remediation:approve``) approve,
reject, ask for information, cancel, confirm backups and database upgrades, and may roll a change back. Trust Data
staff can never approve (the permission is not grantable).

Staff side (``/ops/...``): the engineer assigned to an authorised request proposes, executes and rolls back
changes for that request's website; the Remediation Centre lists every operation (no file details).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Header, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.api.deps import PlatformContext, TenantContext, require, require_platform
from app.core.errors import Conflict, Forbidden, NotFound, ValidationFailed
from app.core.permissions import P
from app.db.session import get_db
from app.models import RemediationOperation, Website
from app.services import backups, remediation_ops, service_desk
from app.services.remediation import RemediationError

router = APIRouter(prefix="/tenants/{tenant_id}/remediation", tags=["remediation"])
ops = APIRouter(prefix="/ops", tags=["operations"])

_STATUS = "^(open|attention|" + "|".join(remediation_ops.STATUS_LABELS) + ")$"


def _limit(user_id: uuid.UUID, action: str, limit: int = 30, window: int = 300) -> None:
    from app.core.ratelimit import get_limiter

    get_limiter().hit(f"remediation:{action}:{user_id}", limit, window)


class Filters:
    """History filters shared by the lists and the export."""

    def __init__(self, status: str | None = Query(None, pattern=_STATUS), website_id: uuid.UUID | None = None,
                 kind: str | None = Query(None, max_length=32), risk: str | None = Query(None, max_length=16),
                 component: str | None = Query(None, max_length=100),
                 severity: str | None = Query(None, pattern="^(critical|high|medium|low)$"),
                 user_id: uuid.UUID | None = None, date_from: datetime | None = None, date_to: datetime | None = None):
        self.args = {"status": status, "website_id": website_id, "kind": kind, "risk": risk, "component": component,
                     "severity": severity, "user_id": user_id, "date_from": date_from, "date_to": date_to}


def _fail(exc: Exception):
    if isinstance(exc, OperationalError):
        return Conflict("This operation is being changed by someone else right now; try again in a moment.")
    if isinstance(exc, remediation_ops.OperationError | RemediationError | backups.BackupError):
        return ValidationFailed(exc.message, code=exc.code, details=getattr(exc, "details", None) or None)
    raise exc


def _op(db: Session, tenant_id: uuid.UUID, op_id: uuid.UUID) -> RemediationOperation:
    op = db.get(RemediationOperation, op_id)
    if op is None or op.tenant_id != tenant_id:
        raise NotFound("Operation not found.")
    return op


def _website(db: Session, tenant_id: uuid.UUID, website_id: uuid.UUID) -> Website:
    w = db.get(Website, website_id)
    if w is None or w.tenant_id != tenant_id:
        raise NotFound("Website not found.")
    return w


# ---------------------------------------------------------------- tenant: approval centre


@router.get("/operations")
def list_operations(ctx: TenantContext = Depends(require(P.REMEDIATION_READ)), db: Session = Depends(get_db),
                    f: Filters = Depends()) -> dict:
    rows = remediation_ops.listing(db, tenant_id=ctx.tenant_id, **f.args)
    everything = remediation_ops.listing(db, tenant_id=ctx.tenant_id, limit=1000)
    return {"items": [remediation_ops.op_dict(db, o) for o in rows], "counts": remediation_ops.counts(everything),
            "can_approve": ctx.has(P.REMEDIATION_APPROVE), "policy": backups.POLICY,
            "outcomes": remediation_ops.OUTCOMES}


@router.get("/operations/export.csv")
def export_operations(ctx: TenantContext = Depends(require(P.REMEDIATION_READ)), db: Session = Depends(get_db),
                      f: Filters = Depends()) -> Response:
    rows = remediation_ops.listing(db, tenant_id=ctx.tenant_id, limit=5000, **f.args)
    return Response(remediation_ops.export_csv(db, rows), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="remediation-history.csv"'})


@router.get("/operations/{op_id}")
def get_operation(op_id: uuid.UUID, ctx: TenantContext = Depends(require(P.REMEDIATION_READ)),
                  db: Session = Depends(get_db)) -> dict:
    op = _op(db, ctx.tenant_id, op_id)
    out = remediation_ops.op_dict(db, op, detail=True)
    out["can_approve"] = ctx.has(P.REMEDIATION_APPROVE) and ctx.user.id != op.requested_by
    return out


class ApproveIn(BaseModel):
    confirm: bool
    backup_acknowledged: bool
    typed_hostname: str | None = Field(None, max_length=253)
    phrase: str | None = Field(None, max_length=40)
    note: str | None = Field(None, max_length=2000)


@router.post("/operations/{op_id}/approve")
def approve_operation(op_id: uuid.UUID, body: ApproveIn, ctx: TenantContext = Depends(require(P.REMEDIATION_APPROVE)),
                      db: Session = Depends(get_db)) -> dict:
    if ctx.grant is not None:
        raise ValidationFailed("Changes must be approved by the customer, not by service staff.",
                               code="separation_of_duties")
    _limit(ctx.user.id, "decide")
    op = _op(db, ctx.tenant_id, op_id)
    try:
        remediation_ops.approve(db, op, user_id=ctx.user.id, actor=ctx.actor(), confirm=body.confirm,
                                backup_acknowledged=body.backup_acknowledged, typed_hostname=body.typed_hostname,
                                phrase=body.phrase, note=body.note)
    except (remediation_ops.OperationError, OperationalError) as exc:
        if getattr(exc, "code", "") == "backup_required":
            db.commit()  # keep the audit entry of the refusal
        raise _fail(exc) from exc
    _ticket_note(db, op, ctx.user.id, f"Approved {op.reference} ({op.proposal.get('operation')}). The assigned "
                                      "engineer may now carry out exactly this change.", staff=False)
    db.commit()
    return remediation_ops.op_dict(db, op, detail=True)


class DecisionIn(BaseModel):
    decision: str = Field(pattern="^(reject|request_info|cancel)$")
    note: str | None = Field(None, max_length=2000)


@router.post("/operations/{op_id}/decision")
def decide_operation(op_id: uuid.UUID, body: DecisionIn, ctx: TenantContext = Depends(require(P.REMEDIATION_APPROVE)),
                     db: Session = Depends(get_db)) -> dict:
    if ctx.grant is not None:
        raise ValidationFailed("Decisions are the customer's.", code="separation_of_duties")
    op = _op(db, ctx.tenant_id, op_id)
    try:
        remediation_ops.decide(db, op, body.decision, user_id=ctx.user.id, actor=ctx.actor(), note=body.note)
    except remediation_ops.OperationError as exc:
        raise _fail(exc) from exc
    verb = {"reject": "Rejected", "request_info": "Asked for more information on", "cancel": "Cancelled"}[body.decision]
    _ticket_note(db, op, ctx.user.id, f"{verb} {op.reference}" + (f": {body.note}" if body.note else "."), staff=False)
    db.commit()
    return remediation_ops.op_dict(db, op, detail=True)


@router.post("/operations/{op_id}/db-upgrade-done")
def db_upgrade_done(op_id: uuid.UUID, ctx: TenantContext = Depends(require(P.REMEDIATION_APPROVE)),
                    db: Session = Depends(get_db)) -> dict:
    op = _op(db, ctx.tenant_id, op_id)
    try:
        remediation_ops.confirm_db_upgrade(db, op, user_id=ctx.user.id, actor=ctx.actor())
    except remediation_ops.OperationError as exc:
        raise _fail(exc) from exc
    db.commit()
    remediation_ops.dispatch_pending(db)
    return remediation_ops.op_dict(db, op, detail=True)


@router.post("/operations/{op_id}/rollback")
def customer_rollback(op_id: uuid.UUID, ctx: TenantContext = Depends(require(P.REMEDIATION_APPROVE)),
                      db: Session = Depends(get_db)) -> dict:
    """Putting the previous state back is always the customer's right (it restores, never removes)."""
    _limit(ctx.user.id, "rollback", 10)
    op = _op(db, ctx.tenant_id, op_id)
    try:
        op = remediation_ops.rollback(db, op.id, user_id=ctx.user.id, actor=ctx.actor())
    except (remediation_ops.OperationError, RemediationError, OperationalError) as exc:
        raise _fail(exc) from exc
    return remediation_ops.op_dict(db, op, detail=True)


@router.get("/backups")
def list_backups(website_id: uuid.UUID, ctx: TenantContext = Depends(require(P.REMEDIATION_READ)),
                 db: Session = Depends(get_db)) -> dict:
    w = _website(db, ctx.tenant_id, website_id)
    return {"items": [backups.as_dict(v) for v in backups.latest(db, w.id)],
            "max_age_hours": backups.get_settings().remediation_backup_max_age_hours, "levels": backups.LEVELS}


class BackupConfirmIn(BaseModel):
    website_id: uuid.UUID
    backup_at: datetime
    backup_type: str = Field(min_length=2, max_length=80)
    location: str = Field(min_length=2, max_length=500)
    statement: str = Field(min_length=10, max_length=2000)
    restore_tested: bool = False
    confirm: bool


@router.post("/backups")
def confirm_backup(body: BackupConfirmIn, ctx: TenantContext = Depends(require(P.REMEDIATION_APPROVE)),
                   db: Session = Depends(get_db)) -> dict:
    if ctx.grant is not None:
        raise ValidationFailed("Only the website owner can confirm a backup.", code="separation_of_duties")
    if not body.confirm:
        raise ValidationFailed("Confirm that the statement is true.", code="confirmation_required")
    w = _website(db, ctx.tenant_id, body.website_id)
    try:
        v = backups.confirm_by_owner(db, w, backup_at=body.backup_at, backup_type=body.backup_type,
                                     location=body.location, statement=body.statement,
                                     restore_tested=body.restore_tested, actor=ctx.actor(), user_id=ctx.user.id)
    except backups.BackupError as exc:
        raise _fail(exc) from exc
    db.commit()
    return backups.as_dict(v)


def _ticket_note(db: Session, op: RemediationOperation, user_id: uuid.UUID, text: str, staff: bool) -> None:
    from app.models import SupportTicket

    t = db.get(SupportTicket, op.ticket_id) if op.ticket_id else None
    if t is not None:
        service_desk.add_message(db, t, user_id, text, staff=staff, kind="status")


# ---------------------------------------------------------------- staff: assigned engineer


def _engineer(pc: PlatformContext, ticket_id: uuid.UUID):
    from app.api.v1.platform import _desk_ticket, _remediation_gate

    t = _desk_ticket(pc.db, ticket_id)
    blocked = _remediation_gate(pc.db, t, pc.principal.user.id)
    return t, blocked


@ops.get("/service-desk/{ticket_id}/remediation/operations")
def desk_operations(ticket_id: uuid.UUID, pc: PlatformContext = Depends(require_platform(P.OPS_SERVICE_DESK))) -> dict:
    db = pc.db
    t, blocked = _engineer(pc, ticket_id)
    w = db.get(Website, t.website_id) if t.website_id else None
    rows = remediation_ops.listing(db, ticket_id=t.id)
    return {"blocked": blocked,
            "items": [remediation_ops.op_dict(db, o, detail=not blocked) for o in rows],
            # Component and backup details are site data: only for the engineer allowed to act.
            "update_candidates": remediation_ops.update_candidates(db, w) if (w and not blocked) else [],
            "backups": [backups.as_dict(v) for v in backups.latest(db, w.id)][:5] if (w and not blocked) else [],
            "policy": backups.POLICY}


class ProposeIn(BaseModel):
    kind: str = Field(pattern="^(plugin_update|theme_update|component_disable|component_remove|file_quarantine|"
                              "folder_quarantine|purge)$")
    product: str | None = Field(None, pattern="^(wordpress-plugin|wordpress-theme)$")
    slug: str | None = Field(None, max_length=200)
    root: str = Field("", max_length=1024)
    target_version: str | None = Field(None, max_length=64)
    files: list[dict[str, str]] = Field(default_factory=list, max_length=200)
    folder: str | None = Field(None, max_length=1024)
    source_operation_id: uuid.UUID | None = None


@ops.post("/service-desk/{ticket_id}/remediation/operations")
def desk_propose(ticket_id: uuid.UUID, body: ProposeIn,
                 idempotency_key: str | None = Header(None, alias="Idempotency-Key", max_length=64),
                 pc: PlatformContext = Depends(require_platform(P.OPS_SERVICE_DESK))) -> dict:
    db = pc.db
    t, blocked = _engineer(pc, ticket_id)
    if blocked:
        raise ValidationFailed(blocked, code="not_permitted")
    _limit(pc.principal.user.id, "propose")
    w = db.get(Website, t.website_id)
    try:
        op = remediation_ops.propose(db, website=w, ticket=t, kind=body.kind, params=body.model_dump(mode="json"),
                                     user_id=pc.principal.user.id, actor=pc.principal.actor(t.grant_id),
                                     idempotency_key=idempotency_key)
    except remediation_ops.OperationError as exc:
        raise _fail(exc) from exc
    _ticket_note(db, op, pc.principal.user.id, f"Proposed change {op.reference}: {op.proposal['expected_outcome']} "
                 "It needs your approval in Remediation approvals before anything is changed.", staff=True)
    db.commit()
    return remediation_ops.op_dict(db, op, detail=True)


@ops.post("/service-desk/{ticket_id}/remediation/operations/{op_id}/execute")
def desk_execute(ticket_id: uuid.UUID, op_id: uuid.UUID,
                 pc: PlatformContext = Depends(require_platform(P.OPS_SERVICE_DESK))) -> dict:
    db = pc.db
    t, blocked = _engineer(pc, ticket_id)
    if blocked:
        raise ValidationFailed(blocked, code="not_permitted")
    _limit(pc.principal.user.id, "execute", 10)
    op = db.get(RemediationOperation, op_id)
    if op is None or op.ticket_id != t.id:
        raise NotFound("Operation not found.")
    try:
        op = remediation_ops.execute(db, op.id, user_id=pc.principal.user.id, actor=pc.principal.actor(t.grant_id))
    except (remediation_ops.OperationError, RemediationError, OperationalError) as exc:
        db.commit()  # keep a withdrawn approval / expiry and its audit entry
        raise _fail(exc) from exc
    _ticket_note(db, op, pc.principal.user.id, f"{op.reference}: {remediation_ops.STATUS_LABELS.get(op.status)}."
                 + (f" {op.status_detail}" if op.status_detail else ""), staff=True)
    db.commit()
    return remediation_ops.op_dict(db, op, detail=True)


@ops.post("/service-desk/{ticket_id}/remediation/operations/{op_id}/rollback")
def desk_rollback(ticket_id: uuid.UUID, op_id: uuid.UUID,
                  pc: PlatformContext = Depends(require_platform(P.OPS_SERVICE_DESK))) -> dict:
    db = pc.db
    t, blocked = _engineer(pc, ticket_id)
    if blocked:
        raise ValidationFailed(blocked, code="not_permitted")
    _limit(pc.principal.user.id, "rollback", 10)
    op = db.get(RemediationOperation, op_id)
    if op is None or op.ticket_id != t.id:
        raise NotFound("Operation not found.")
    try:
        op = remediation_ops.rollback(db, op.id, user_id=pc.principal.user.id, actor=pc.principal.actor(t.grant_id))
    except (remediation_ops.OperationError, RemediationError, OperationalError) as exc:
        raise _fail(exc) from exc
    _ticket_note(db, op, pc.principal.user.id, f"{op.reference}: {remediation_ops.STATUS_LABELS.get(op.status)}. "
                 f"{op.status_detail or ''}", staff=True)
    db.commit()
    return remediation_ops.op_dict(db, op, detail=True)


@ops.post("/service-desk/{ticket_id}/remediation/backup-check")
def desk_backup_check(ticket_id: uuid.UUID, pc: PlatformContext = Depends(require_platform(P.OPS_SERVICE_DESK))) -> dict:
    db = pc.db
    t, blocked = _engineer(pc, ticket_id)
    if blocked:
        raise ValidationFailed(blocked, code="not_permitted")
    _limit(pc.principal.user.id, "backup_check", 10)
    v = backups.check_cpanel(db, db.get(Website, t.website_id), pc.principal.actor(t.grant_id), pc.principal.user.id)
    db.commit()
    return backups.as_dict(v)


@ops.get("/remediation/operations")
def centre_operations(pc: PlatformContext = Depends(require_platform()), f: Filters = Depends(),
                      tenant_id: uuid.UUID | None = None) -> dict:
    """Remediation Centre: every controlled operation and its state (no file lists). Service desk staff and
    read-only auditors."""
    perms = pc.principal.platform_permissions
    if P.OPS_SERVICE_DESK not in perms and P.PLATFORM_AUDIT_READ not in perms:
        raise Forbidden("You do not have permission to perform this action.")
    rows = remediation_ops.listing(pc.db, tenant_id=tenant_id, limit=500, **f.args)
    everything = remediation_ops.listing(pc.db, limit=2000)
    return {"items": [remediation_ops.op_dict(pc.db, o) for o in rows], "counts": remediation_ops.counts(everything)}
