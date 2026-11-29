"""Investigation Centre (tenant): timeline across findings, correlated leads, shared indicators, cases."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import TenantContext, require
from app.core.errors import NotFound, ValidationFailed
from app.core.permissions import P
from app.db.session import get_db
from app.models import InvestigationCase, Website
from app.services import audit
from app.services import investigation_centre as centre

router = APIRouter(prefix="/tenants/{tenant_id}/investigation-centre", tags=["investigations"])

KINDS = ("incident", "file_change", "code_risk", "persistence", "vulnerability", "remediation", "investigation",
         "attestation")


def _site(db: Session, ctx: TenantContext, website_id: uuid.UUID | None) -> uuid.UUID | None:
    if website_id is None:
        return None
    w = db.execute(select(Website.id).where(Website.id == website_id, Website.tenant_id == ctx.tenant_id)).scalar_one_or_none()
    if w is None:
        raise NotFound("Website not found.")
    return w


@router.get("/timeline")
def timeline(ctx: TenantContext = Depends(require(P.INCIDENTS_READ)), db: Session = Depends(get_db),
             website_id: uuid.UUID | None = None, kind: list[str] = Query(default=[]),
             days: int = Query(90, ge=1, le=365)) -> dict:
    kinds = [k for k in kind if k in KINDS]
    return {"items": centre.timeline(db, ctx.tenant_id, _site(db, ctx, website_id), kinds, days)}


@router.get("/leads")
def leads(ctx: TenantContext = Depends(require(P.INCIDENTS_READ)), db: Session = Depends(get_db),
          website_id: uuid.UUID | None = None) -> dict:
    return {"items": centre.leads(db, ctx.tenant_id, _site(db, ctx, website_id))}


@router.get("/indicators")
def indicators(ctx: TenantContext = Depends(require(P.INCIDENTS_READ)), db: Session = Depends(get_db)) -> dict:
    return {"items": centre.indicators(db, ctx.tenant_id)}


def _case(db: Session, ctx: TenantContext, case_id: uuid.UUID) -> InvestigationCase:
    c = db.execute(select(InvestigationCase).where(InvestigationCase.id == case_id,
                                                   InvestigationCase.tenant_id == ctx.tenant_id)).scalar_one_or_none()
    if c is None:
        raise NotFound("Case not found.")
    return c


@router.get("/cases")
def list_cases(ctx: TenantContext = Depends(require(P.INCIDENTS_READ)), db: Session = Depends(get_db),
               status: str | None = Query(None, pattern="^(open|closed)$")) -> dict:
    q = select(InvestigationCase).where(InvestigationCase.tenant_id == ctx.tenant_id)
    if status:
        q = q.where(InvestigationCase.status == status)
    return {"items": [centre.case_dict(db, c) for c in db.execute(q.order_by(InvestigationCase.updated_at.desc())
                                                                    .limit(200)).scalars()]}


class CaseIn(BaseModel):
    lead_key: str | None = Field(default=None, max_length=64)
    member_ids: list[str] = Field(default_factory=list, max_length=200)
    title: str | None = Field(default=None, max_length=300)
    website_id: uuid.UUID | None = None


@router.post("/cases", status_code=201)
def create_case(body: CaseIn, ctx: TenantContext = Depends(require(P.INCIDENTS_MANAGE)),
                db: Session = Depends(get_db)) -> dict:
    try:
        c = centre.create_case(db, ctx.tenant_id, ctx.user.id, lead_key=body.lead_key, member_ids=body.member_ids,
                               title=(body.title or "").strip() or None, website_id=_site(db, ctx, body.website_id))
    except centre.CaseError as exc:
        raise ValidationFailed(exc.message, code=exc.code) from exc
    audit.record(db, "investigation.case_opened", actor=ctx.actor(), tenant_id=ctx.tenant_id,
                 target_type="investigation_case", target_id=c.id, details={"reference": c.reference,
                                                                           "lead": body.lead_key})
    db.commit()
    return centre.case_dict(db, c, detail=True)


@router.get("/cases/{case_id}")
def get_case(case_id: uuid.UUID, ctx: TenantContext = Depends(require(P.INCIDENTS_READ)),
             db: Session = Depends(get_db)) -> dict:
    return centre.case_dict(db, _case(db, ctx, case_id), detail=True)


class CasePatch(BaseModel):
    status: str | None = Field(default=None, pattern="^(open|closed)$")
    conclusion: str | None = Field(default=None, max_length=10000)
    title: str | None = Field(default=None, min_length=1, max_length=300)


@router.patch("/cases/{case_id}")
def update_case(case_id: uuid.UUID, body: CasePatch, ctx: TenantContext = Depends(require(P.INCIDENTS_MANAGE)),
                db: Session = Depends(get_db)) -> dict:
    c = _case(db, ctx, case_id)
    try:
        if body.title:
            c.title = body.title.strip()
        if body.status or body.conclusion is not None:
            centre.set_status(c, body.status or c.status, body.conclusion)
    except centre.CaseError as exc:
        raise ValidationFailed(exc.message, code=exc.code) from exc
    audit.record(db, "investigation.case_updated", actor=ctx.actor(), tenant_id=ctx.tenant_id,
                 target_type="investigation_case", target_id=c.id, details={"status": c.status})
    db.commit()
    return centre.case_dict(db, c, detail=True)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


@router.post("/cases/{case_id}/notes")
def add_note(case_id: uuid.UUID, body: NoteIn, ctx: TenantContext = Depends(require(P.INCIDENTS_MANAGE)),
             db: Session = Depends(get_db)) -> dict:
    c = _case(db, ctx, case_id)
    centre.add_note(c, ctx.user.id, ctx.user.full_name or ctx.user.email, body.body.strip())
    db.commit()
    return centre.case_dict(db, c, detail=True)


@router.post("/cases/{case_id}/investigation", status_code=202)
def investigate(case_id: uuid.UUID, ctx: TenantContext = Depends(require(P.INCIDENTS_MANAGE)),
                db: Session = Depends(get_db)) -> dict:
    from app.services import investigation

    c = _case(db, ctx, case_id)
    from app.core.ratelimit import get_limiter

    get_limiter().hit(f"case-investigate:{ctx.tenant_id}", 10, 3600)
    try:
        inv, created = centre.start_investigation(db, c, ctx.user.id)
    except centre.CaseError as exc:
        raise ValidationFailed(exc.message, code=exc.code) from exc
    audit.record(db, "investigation.case_investigation_started", actor=ctx.actor(), tenant_id=ctx.tenant_id,
                 target_type="investigation_case", target_id=c.id, details={"investigation": str(inv.id)})
    db.commit()
    if created:
        investigation.dispatch(inv.id)
    return centre.case_dict(db, c, detail=True)
