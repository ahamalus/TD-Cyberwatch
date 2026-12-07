"""remediation plans and steps; permission fixes and quarantine location on remediation actions

Revision ID: 0016
Revises: 0015
Create Date: 2026-11-30 10:00:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0016"
down_revision: Union[str, Sequence[str], None] = "0015"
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


ACTION_CK = "ck_remediation_actions_ck_remediation_actions_action"  # name as created by 0009's naming convention


def upgrade() -> None:
    op.execute(f"ALTER TABLE remediation_actions DROP CONSTRAINT IF EXISTS {ACTION_CK}")
    op.execute(f"ALTER TABLE remediation_actions ADD CONSTRAINT {ACTION_CK} "
               "CHECK (action IN ('restore_genuine','quarantine','fix_permissions'))")
    op.add_column("remediation_actions", sa.Column("before_mode", sa.Integer(), nullable=True))
    op.add_column("remediation_actions", sa.Column("after_mode", sa.Integer(), nullable=True))
    op.add_column("remediation_actions", sa.Column("quarantine_location", sa.String(1024), nullable=True))
    op.create_table(
        "remediation_plans",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("tenant_id", sa.UUID(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("website_id", sa.UUID(), sa.ForeignKey("websites.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ticket_id", sa.UUID(), sa.ForeignKey("support_tickets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verification_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("outcome", postgresql.JSONB(), nullable=False),
        sa.CheckConstraint("status IN ('draft','in_progress','verifying','verified','needs_attention','cancelled')",
                           name="ck_remediation_plans_status"),
    )
    op.create_index("ix_remediation_plans_tenant", "remediation_plans", ["tenant_id"])
    op.create_index("ix_remediation_plans_website", "remediation_plans", ["website_id", "status"])
    _rls("remediation_plans")
    op.create_table(
        "remediation_plan_steps",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("tenant_id", sa.UUID(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("plan_id", sa.UUID(), sa.ForeignKey("remediation_plans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("action", sa.String(24), nullable=False),
        sa.Column("automated", sa.Boolean(), nullable=False),
        sa.Column("path", sa.String(2048), nullable=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("reason", sa.String(1000), nullable=False),
        sa.Column("blocked_reason", sa.String(500), nullable=True),
        sa.Column("expected_sha256", sa.String(64), nullable=True),
        sa.Column("expected_mode", sa.Integer(), nullable=True),
        sa.Column("ref", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("action_id", sa.UUID(), sa.ForeignKey("remediation_actions.id", ondelete="SET NULL"), nullable=True),
        sa.Column("error", sa.String(1000), nullable=True),
        sa.Column("note", sa.String(1000), nullable=True),
        sa.Column("done_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("done_by", sa.UUID(), nullable=True),
        sa.Column("verification", sa.String(16), nullable=False),
        sa.Column("verification_detail", sa.String(500), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status IN ('pending','done','failed','manual_done','skipped','blocked')",
                           name="ck_remediation_plan_steps_status"),
    )
    op.create_index("ix_remediation_plan_steps_plan", "remediation_plan_steps", ["plan_id", "position"])
    _rls("remediation_plan_steps")


def downgrade() -> None:
    op.drop_table("remediation_plan_steps")
    op.drop_table("remediation_plans")
    for c in ("quarantine_location", "after_mode", "before_mode"):
        op.drop_column("remediation_actions", c)
    op.execute("DELETE FROM remediation_actions WHERE action = 'fix_permissions'")
    op.execute(f"ALTER TABLE remediation_actions DROP CONSTRAINT IF EXISTS {ACTION_CK}")
    op.execute(f"ALTER TABLE remediation_actions ADD CONSTRAINT {ACTION_CK} "
               "CHECK (action IN ('restore_genuine','quarantine'))")
