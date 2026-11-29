"""investigation cases (Investigation Centre)

Revision ID: 0017
Revises: 0016
Create Date: 2026-11-30 14:00:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0017"
down_revision: Union[str, Sequence[str], None] = "0016"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RLS_POLICY = """
CREATE POLICY tenant_isolation ON investigation_cases
USING (current_setting('app.scope', true) = 'platform' OR (current_setting('app.scope', true) = 'tenant'
       AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid))
WITH CHECK (current_setting('app.scope', true) = 'platform' OR (current_setting('app.scope', true) = 'tenant'
       AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid))
"""


def upgrade() -> None:
    op.create_table(
        "investigation_cases",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("tenant_id", sa.UUID(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("website_id", sa.UUID(), sa.ForeignKey("websites.id", ondelete="SET NULL"), nullable=True),
        sa.Column("reference", sa.String(32), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("hypothesis", postgresql.JSONB(), nullable=False),
        sa.Column("lead_key", sa.String(64), nullable=True),
        sa.Column("members", postgresql.JSONB(), nullable=False),
        sa.Column("notes", postgresql.JSONB(), nullable=False),
        sa.Column("conclusion", sa.Text(), nullable=True),
        sa.Column("investigation_id", sa.UUID(), sa.ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status IN ('open','closed')", name="ck_investigation_cases_status"),
    )
    op.create_index("ix_investigation_cases_tenant", "investigation_cases", ["tenant_id", "status"])
    op.create_index("uq_investigation_cases_reference", "investigation_cases", ["tenant_id", "reference"], unique=True)
    op.execute("ALTER TABLE investigation_cases ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE investigation_cases FORCE ROW LEVEL SECURITY")
    op.execute(RLS_POLICY)


def downgrade() -> None:
    op.drop_table("investigation_cases")
