"""Wordfence Intelligence API v3: descriptions, remediation and CWE on cached vulnerability records; sync history
(last failure, last error, details) per intelligence source

Revision ID: 0019
Revises: 0018
Create Date: 2026-11-30 21:00:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0019"
down_revision: Union[str, Sequence[str], None] = "0018"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("vulnerability_records", sa.Column("description", sa.Text()))
    op.add_column("vulnerability_records", sa.Column("remediation", sa.Text()))
    op.add_column("vulnerability_records", sa.Column("cwe", sa.String(200)))
    op.add_column("vulnerability_records", sa.Column("cvss_vector", sa.String(200)))
    op.add_column("intel_provider_status", sa.Column("last_failure_at", sa.DateTime(timezone=True)))
    op.add_column("intel_provider_status", sa.Column("last_error", sa.String(1000)))
    op.add_column("intel_provider_status", sa.Column("meta", postgresql.JSONB(), nullable=False,
                                                     server_default=sa.text("'{}'::jsonb")))


def downgrade() -> None:
    for col in ("meta", "last_error", "last_failure_at"):
        op.drop_column("intel_provider_status", col)
    for col in ("cvss_vector", "cwe", "remediation", "description"):
        op.drop_column("vulnerability_records", col)
