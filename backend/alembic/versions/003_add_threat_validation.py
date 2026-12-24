"""Add cross-source validation columns to threats.

Revision ID: 003_threat_validation
Revises: 002_multi_domain
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '003_threat_validation'
down_revision: Union[str, None] = '002_multi_domain'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('threats', sa.Column('validation_score', sa.Numeric(3, 2), nullable=False, server_default='0.50'))
    op.add_column('threats', sa.Column('cross_sources', sa.JSON(), nullable=False, server_default='[]'))


def downgrade() -> None:
    op.drop_column('threats', 'cross_sources')
    op.drop_column('threats', 'validation_score')
