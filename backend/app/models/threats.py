"""Code risk analyses and persistence findings per website (tenant data, row-level security).

``code_analyses``: one row per file with at least one risk indicator (see app/analysis/code_risk.py), replaced when
the file's content changes, removed when the file is gone, genuine (identical to the official release) or clean.
It holds short excerpts of the customer's code as evidence, so it is tenant-scoped (unlike the shared malware
verdict cache, which holds only signature names).

``persistence_findings``: ways back in found by the persistence checks (app/analysis/persistence.py), open until a
complete scan no longer finds them.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPk, utcnow


class CodeAnalysis(UUIDPk, Base):
    __tablename__ = "code_analyses"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    path: Mapped[str] = mapped_column(String(2048), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    analyser_version: Mapped[str] = mapped_column(String(16), nullable=False)
    mode: Mapped[str] = mapped_column(String(16), nullable=False)  # full | injected
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    level: Mapped[str] = mapped_column(String(16), nullable=False)
    tier: Mapped[str | None] = mapped_column(String(16))
    # {"indicators": [...], "functions": [...], "obfuscation": {...}, "injected": [...], "removed_lines": n}
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    # {"summary", "impact", "remediation", "false_positive": {"likelihood", "reason"}}
    explanation: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    official_ref: Mapped[str | None] = mapped_column(String(200))
    analysed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint("website_id", "path", name="uq_code_analysis_path"),
        Index("ix_code_analyses_tenant", "tenant_id"),
    )


class PersistenceFinding(UUIDPk, Base):
    __tablename__ = "persistence_findings"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    check_key: Mapped[str] = mapped_column(String(32), nullable=False)
    path: Mapped[str] = mapped_column(String(2048), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    detail: Mapped[str] = mapped_column(String(2000), nullable=False)
    evidence: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # open | resolved
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("website_id", "check_key", "path", name="uq_persistence_finding"),
        Index("ix_persistence_findings_tenant", "tenant_id"),
    )
