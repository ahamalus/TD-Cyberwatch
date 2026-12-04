"""code risk analysis, malware confidence tiers and persistence findings

Revision ID: 0014
Revises: 0013
Create Date: 2026-11-29 14:00:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0014"
down_revision: Union[str, Sequence[str], None] = "0013"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RLS_POLICY = """
CREATE POLICY tenant_isolation ON {table}
USING (current_setting('app.scope', true) = 'platform' OR (current_setting('app.scope', true) = 'tenant'
       AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid))
WITH CHECK (current_setting('app.scope', true) = 'platform' OR (current_setting('app.scope', true) = 'tenant'
       AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid))
"""


def _rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(RLS_POLICY.format(table=table))


def upgrade() -> None:
    op.add_column("file_inventory_items", sa.Column("risk_score", sa.Integer(), nullable=True))
    op.add_column("file_inventory_items", sa.Column("risk_level", sa.String(16), nullable=True))
    op.add_column("file_inventory_items", sa.Column("threat_tier", sa.String(16), nullable=True))
    op.create_table(
        "code_analyses",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("tenant_id", sa.UUID(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("website_id", sa.UUID(), sa.ForeignKey("websites.id", ondelete="CASCADE"), nullable=False),
        sa.Column("path", sa.String(2048), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("analyser_version", sa.String(16), nullable=False),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("level", sa.String(16), nullable=False),
        sa.Column("tier", sa.String(16), nullable=True),
        sa.Column("details", postgresql.JSONB(), nullable=False),
        sa.Column("explanation", postgresql.JSONB(), nullable=False),
        sa.Column("official_ref", sa.String(200), nullable=True),
        sa.Column("analysed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("website_id", "path", name="uq_code_analysis_path"),
    )
    op.create_index("ix_code_analyses_tenant", "code_analyses", ["tenant_id"])
    _rls("code_analyses")
    op.create_table(
        "persistence_findings",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("tenant_id", sa.UUID(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("website_id", sa.UUID(), sa.ForeignKey("websites.id", ondelete="CASCADE"), nullable=False),
        sa.Column("check_key", sa.String(32), nullable=False),
        sa.Column("path", sa.String(2048), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("detail", sa.String(2000), nullable=False),
        sa.Column("evidence", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("website_id", "check_key", "path", name="uq_persistence_finding"),
        sa.CheckConstraint("status IN ('open','resolved')", name="ck_persistence_findings_status"),
    )
    op.create_index("ix_persistence_findings_tenant", "persistence_findings", ["tenant_id"])
    _rls("persistence_findings")


def downgrade() -> None:
    op.drop_table("persistence_findings")
    op.drop_table("code_analyses")
    for c in ("threat_tier", "risk_level", "risk_score"):
        op.drop_column("file_inventory_items", c)
