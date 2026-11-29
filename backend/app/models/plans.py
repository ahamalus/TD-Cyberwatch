"""Remediation plans (tenant data, row-level security).

A plan lists, in a safe order, every step needed to clean and secure one website for a service request: the
automated file actions CyberWatch can perform (quarantine, restore the official file, fix permissions, start an
entry-point investigation) and the manual steps it cannot (edit configuration lines, update components until the
WordPress plugin connector exists, change passwords). After the steps, a verification scan checks each one and
records the outcome.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPk, utcnow

PLAN_STATUSES = ("draft", "in_progress", "verifying", "verified", "needs_attention", "cancelled")
STEP_STATUSES = ("pending", "done", "failed", "manual_done", "skipped", "blocked")
VERIFICATIONS = ("pending", "verified", "still_present", "reappeared", "not_verifiable")


class RemediationPlan(UUIDPk, Base):
    __tablename__ = "remediation_plans"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    ticket_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("support_tickets.id", ondelete="SET NULL")
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    verification_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # {"result": verified | partial | failed, "summary": str, "counts": {...}, "cleaned": ..., "secured": ...}
    outcome: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    __table_args__ = (Index("ix_remediation_plans_tenant", "tenant_id"),
                      Index("ix_remediation_plans_website", "website_id", "status"))


class RemediationPlanStep(UUIDPk, Base):
    __tablename__ = "remediation_plan_steps"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    plan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("remediation_plans.id", ondelete="CASCADE"), nullable=False
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    # investigate | malware_file | core_file | unexpected_file | persistence | permissions | config | component |
    # credentials
    kind: Mapped[str] = mapped_column(String(24), nullable=False)
    # quarantine | restore_genuine | fix_permissions | investigate | manual | update_component
    action: Mapped[str] = mapped_column(String(24), nullable=False)
    automated: Mapped[bool] = mapped_column(Boolean, nullable=False)
    path: Mapped[str | None] = mapped_column(String(2048))
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    reason: Mapped[str] = mapped_column(String(1000), nullable=False)
    blocked_reason: Mapped[str | None] = mapped_column(String(500))
    expected_sha256: Mapped[str | None] = mapped_column(String(64))
    expected_mode: Mapped[int | None] = mapped_column(Integer)
    # What verification looks at: {"persistence_finding": id} | {"component": "product:root:slug"} | ...
    ref: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    action_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("remediation_actions.id", ondelete="SET NULL")
    )
    error: Mapped[str | None] = mapped_column(String(1000))
    note: Mapped[str | None] = mapped_column(String(1000))
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    done_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    verification: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    verification_detail: Mapped[str | None] = mapped_column(String(500))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_remediation_plan_steps_plan", "plan_id", "position"),)
