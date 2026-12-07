"""Vulnerability accuracy: verification flags on findings; CVSS vector, CWE and affected ranges from NVD; WordPress
and PHP compatibility of releases from wordpress.org

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-04 10:00:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0020"
down_revision: Union[str, Sequence[str], None] = "0019"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("vulnerability_findings", sa.Column("verification", postgresql.JSONB(), nullable=False,
                                                      server_default=sa.text("'[]'::jsonb")))
    op.add_column("cve_records", sa.Column("vector", sa.String(200)))
    op.add_column("cve_records", sa.Column("cwe", sa.String(200)))
    op.add_column("cve_records", sa.Column("cpe_ranges", postgresql.JSONB(), nullable=False,
                                           server_default=sa.text("'[]'::jsonb")))
    op.add_column("cve_records", sa.Column("source", sa.String(120)))
    for col in ("requires_wp", "tested_wp", "requires_php"):
        op.add_column("component_releases", sa.Column(col, sa.String(32)))


def downgrade() -> None:
    for col in ("requires_wp", "tested_wp", "requires_php"):
        op.drop_column("component_releases", col)
    for col in ("source", "cpe_ranges", "cwe", "vector"):
        op.drop_column("cve_records", col)
    op.drop_column("vulnerability_findings", "verification")
