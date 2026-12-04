"""Website security score history and security attestations (tenant data, row-level security).

``security_scores``: one row per website per day (the latest computation of that day), with the score, grade,
the deductions that explain it and the cleaned/secured statuses at the time.

``security_attestations``: things CyberWatch cannot measure, recorded by a person with the date: passwords and keys
rotated after a compromise, entry point identified. They count towards "secured" only if made after the compromise.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import Date, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPk, utcnow

ATTESTATION_KINDS = {
    "wp_admin_passwords": "WordPress administrator passwords reset",
    "hosting_password": "Hosting / cPanel password changed",
    "ftp_passwords": "FTP / SFTP passwords changed",
    "database_password": "Database password changed (and wp-config.php updated)",
    "wp_salts": "WordPress security keys and salts replaced",
    "entry_point": "Entry point identified and closed",
}
CREDENTIAL_KINDS = ("wp_admin_passwords", "hosting_password", "ftp_passwords", "database_password", "wp_salts")


class SecurityScore(UUIDPk, Base):
    __tablename__ = "security_scores"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    day: Mapped[date] = mapped_column(Date, nullable=False)
    score: Mapped[int | None] = mapped_column(Integer)  # None: not enough data (never scanned)
    grade: Mapped[str | None] = mapped_column(String(2))
    components: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    cleaned_status: Mapped[str] = mapped_column(String(24), nullable=False)
    secured_status: Mapped[str] = mapped_column(String(24), nullable=False)
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint("website_id", "day", name="uq_security_score_day"),
        Index("ix_security_scores_tenant", "tenant_id"),
    )


class SecurityAttestation(UUIDPk, Base):
    __tablename__ = "security_attestations"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    attested_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    attester_role: Mapped[str] = mapped_column(String(16), nullable=False)  # customer | engineer
    note: Mapped[str | None] = mapped_column(String(1000))
    attested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (Index("ix_security_attestations_website", "website_id", "kind", "attested_at"),)
