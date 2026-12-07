"""alert policies: non-incident alert types (score drop, remediation result); Telegram channel

Revision ID: 0018
Revises: 0017
Create Date: 2026-11-30 18:00:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0018"
down_revision: Union[str, Sequence[str], None] = "0017"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("alert_policies", sa.Column(
        "event_types", postgresql.ARRAY(sa.String(32)), nullable=False,
        server_default=sa.text("ARRAY['score_drop','remediation_result']::varchar[]")))


def downgrade() -> None:
    op.execute("DELETE FROM notifications WHERE channel = 'telegram'")
    op.drop_column("alert_policies", "event_types")
