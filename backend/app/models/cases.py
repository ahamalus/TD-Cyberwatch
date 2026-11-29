"""Investigation cases (tenant data, row-level security).

A case groups related findings (incidents, risky files, persistence findings, vulnerabilities, file changes,
remediation actions) that an analyst investigates together, with notes, a conclusion and optionally an entry-point
investigation run. Members are references (``kind:id``) plus a snapshot of their label, so a case still reads
correctly after a finding is resolved or removed.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPk, utcnow


class InvestigationCase(UUIDPk, Base):
    __tablename__ = "investigation_cases"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="SET NULL")
    )
    reference: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")  # open | closed
    hypothesis: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    lead_key: Mapped[str | None] = mapped_column(String(64))
    # [{"id": "incident:<uuid>", "kind": ..., "label": ..., "at": ..., "severity": ...}]
    members: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    # [{"at": ..., "by": user id, "by_name": ..., "text": ...}]
    notes: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    conclusion: Mapped[str | None] = mapped_column(Text)
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL")
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_investigation_cases_tenant", "tenant_id", "status"),
                      Index("uq_investigation_cases_reference", "tenant_id", "reference", unique=True))
