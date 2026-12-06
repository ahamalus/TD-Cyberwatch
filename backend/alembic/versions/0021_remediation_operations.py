"""Controlled remediation (Phase B): backup evidence and operation-specific remediation proposals, approvals,
execution records, verification and rollback

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-06 10:00:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0021"
down_revision: Union[str, Sequence[str], None] = "0020"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLES = ("backup_verifications", "remediation_operations")


def _policy(table: str) -> str:
    return f"""
CREATE POLICY tenant_isolation ON {table}
USING (current_setting('app.scope', true) = 'platform' OR (current_setting('app.scope', true) = 'tenant'
       AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid))
WITH CHECK (current_setting('app.scope', true) = 'platform' OR (current_setting('app.scope', true) = 'tenant'
       AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid))
"""


def upgrade() -> None:
    jsonb = postgresql.JSONB()
    op.create_table(
        "backup_verifications",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("tenant_id", sa.UUID(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("website_id", sa.UUID(), sa.ForeignKey("websites.id", ondelete="CASCADE"), nullable=False),
        sa.Column("method", sa.String(24), nullable=False),  # cpanel | owner | restore_test
        sa.Column("level", sa.String(24), nullable=False),
        sa.Column("backup_at", sa.DateTime(timezone=True)),
        sa.Column("backup_type", sa.String(80)),
        sa.Column("location", sa.String(500)),
        sa.Column("size_bytes", sa.BigInteger()),
        sa.Column("source_status", sa.String(80)),
        sa.Column("metadata", jsonb, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("detail", sa.Text()),
        sa.Column("statement", sa.Text()),
        sa.Column("created_by", sa.UUID()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_backup_verifications_website", "backup_verifications", ["website_id", "created_at"])
    op.create_index("ix_backup_verifications_tenant", "backup_verifications", ["tenant_id"])
    op.create_table(
        "remediation_operations",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("tenant_id", sa.UUID(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("website_id", sa.UUID(), sa.ForeignKey("websites.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ticket_id", sa.UUID(), sa.ForeignKey("support_tickets.id", ondelete="SET NULL")),
        sa.Column("reference", sa.String(32), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("target_key", sa.String(700), nullable=False),
        sa.Column("component", jsonb, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("from_version", sa.String(64)),
        sa.Column("target_version", sa.String(64)),
        sa.Column("files", jsonb, nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("finding_ids", jsonb, nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("risk", sa.String(16), nullable=False),
        sa.Column("proposal", jsonb, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("proposal_hash", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("status_detail", sa.Text()),
        sa.Column("requested_by", sa.UUID()),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_by", sa.UUID()),
        sa.Column("approved_at", sa.DateTime(timezone=True)),
        sa.Column("approval_expires_at", sa.DateTime(timezone=True)),
        sa.Column("approval", jsonb, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("decided_by", sa.UUID()),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("decision_note", sa.Text()),
        sa.Column("backup_verification_id", sa.UUID(),
                  sa.ForeignKey("backup_verifications.id", ondelete="SET NULL")),
        sa.Column("executed_by", sa.UUID()),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("before_state", jsonb, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("after_state", jsonb, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("archive_key", sa.String(300)),
        sa.Column("archive_key_id", sa.String(64)),
        sa.Column("archive_nonce", sa.LargeBinary()),
        sa.Column("archive_size", sa.BigInteger()),
        sa.Column("events", jsonb, nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("verification", jsonb, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("db_upgrade", sa.String(16), nullable=False, server_default="not_applicable"),
        sa.Column("db_upgrade_confirmed_by", sa.UUID()),
        sa.Column("db_upgrade_confirmed_at", sa.DateTime(timezone=True)),
        sa.Column("rollback", jsonb, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("idempotency_key", sa.String(64)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_remediation_operations_tenant", "remediation_operations", ["tenant_id", "status"])
    op.create_index("ix_remediation_operations_website", "remediation_operations", ["website_id", "created_at"])
    # One running or approved operation per target: conflicting concurrent changes are impossible.
    op.create_index("uq_remediation_operations_active_target", "remediation_operations", ["website_id", "target_key"],
                    unique=True, postgresql_where=sa.text(
                        "status IN ('approved', 'executing', 'verifying', 'awaiting_db_upgrade', 'rolling_back')"))
    op.create_index("uq_remediation_operations_idempotency", "remediation_operations", ["tenant_id", "idempotency_key"],
                    unique=True, postgresql_where=sa.text("idempotency_key IS NOT NULL"))
    for t in TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(_policy(t))


def downgrade() -> None:
    for t in reversed(TABLES):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.drop_table(t)
