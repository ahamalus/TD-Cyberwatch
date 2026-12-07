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

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text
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


class BackupVerification(UUIDPk, Base):
    """Evidence that a usable backup exists before a change (Phase B). Each row is one check or confirmation; the
    level says exactly what was established, never more (existence is not recoverability)."""

    __tablename__ = "backup_verifications"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    method: Mapped[str] = mapped_column(String(24), nullable=False)  # cpanel | owner | restore_test
    # exists | metadata_verified | integrity_verified | restore_tested | owner_confirmed | unavailable | failed
    level: Mapped[str] = mapped_column(String(24), nullable=False)
    backup_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    backup_type: Mapped[str | None] = mapped_column(String(80))
    location: Mapped[str | None] = mapped_column(String(500))
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    source_status: Mapped[str | None] = mapped_column(String(80))
    meta: Mapped[dict] = mapped_column("metadata", JSONB, default=dict, nullable=False)
    detail: Mapped[str | None] = mapped_column(Text)
    statement: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (Index("ix_backup_verifications_website", "website_id", "created_at"),
                      Index("ix_backup_verifications_tenant", "tenant_id"))


class RemediationOperation(UUIDPk, Base):
    """One proposed change to a website (update, disable, remove a component; quarantine files; purge), approved
    for its exact contents, executed, verified and, if needed, rolled back. See services/remediation_ops.py."""

    __tablename__ = "remediation_operations"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    ticket_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("support_tickets.id", ondelete="SET NULL")
    )
    reference: Mapped[str] = mapped_column(String(32), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    target_key: Mapped[str] = mapped_column(String(700), nullable=False)
    component: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    from_version: Mapped[str | None] = mapped_column(String(64))
    target_version: Mapped[str | None] = mapped_column(String(64))
    files: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    finding_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    risk: Mapped[str] = mapped_column(String(16), nullable=False)
    proposal: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    proposal_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    status_detail: Mapped[str | None] = mapped_column(Text)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approval_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approval: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str | None] = mapped_column(Text)
    backup_verification_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("backup_verifications.id", ondelete="SET NULL")
    )
    executed_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    before_state: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    after_state: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    archive_key: Mapped[str | None] = mapped_column(String(300))
    archive_key_id: Mapped[str | None] = mapped_column(String(64))
    archive_nonce: Mapped[bytes | None] = mapped_column(LargeBinary)
    archive_size: Mapped[int | None] = mapped_column(BigInteger)
    events: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    verification: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    db_upgrade: Mapped[str] = mapped_column(String(16), default="not_applicable", nullable=False)
    db_upgrade_confirmed_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    db_upgrade_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rollback: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (Index("ix_remediation_operations_tenant", "tenant_id", "status"),
                      Index("ix_remediation_operations_website", "website_id", "created_at"))
