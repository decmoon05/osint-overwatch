"""Add multi-domain support.

Revision ID: 002_multi_domain
Revises: 9ae3eaf63a54
Create Date: 2026-03-31
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '002_multi_domain'
down_revision: Union[str, None] = '9ae3eaf63a54'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Create domains table
    op.create_table('domains',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(255), nullable=False),
        sa.Column('display_name', sa.String(255), nullable=False),
        sa.Column('status', sa.Enum('active', 'paused', 'archived', name='domain_status_enum'), nullable=False, server_default='active'),
        sa.Column('schedule_config', sa.JSON(), server_default='{}'),
        sa.Column('metadata', sa.JSON(), server_default='{}'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()')),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name', name='uq_domain_name'),
    )

    # 2. Insert default domain for existing data
    op.execute("INSERT INTO domains (name, display_name, status) VALUES ('example.ac.kr', 'Example University', 'active')")

    # 3. Add domain_id column to assets (nullable first)
    op.add_column('assets', sa.Column('domain_id', sa.Integer(), nullable=True))
    op.create_foreign_key('fk_assets_domain', 'assets', 'domains', ['domain_id'], ['id'], ondelete='CASCADE')

    # 4. Backfill existing assets with default domain
    op.execute("UPDATE assets SET domain_id = (SELECT id FROM domains WHERE name = 'example.ac.kr')")

    # 5. Set NOT NULL
    op.alter_column('assets', 'domain_id', nullable=False)

    # 6. Drop old unique constraint, create new one
    op.drop_constraint('uq_asset_type_value', 'assets', type_='unique')
    op.create_unique_constraint('uq_domain_asset_type_value', 'assets', ['domain_id', 'asset_type', 'normalized_value'])

    # 7. Add index
    op.create_index('idx_assets_domain', 'assets', ['domain_id'])


def downgrade() -> None:
    op.drop_index('idx_assets_domain', 'assets')
    op.drop_constraint('uq_domain_asset_type_value', 'assets', type_='unique')
    op.create_unique_constraint('uq_asset_type_value', 'assets', ['asset_type', 'normalized_value'])
    op.alter_column('assets', 'domain_id', nullable=True)
    op.drop_constraint('fk_assets_domain', 'assets', type_='foreignkey')
    op.drop_column('assets', 'domain_id')
    op.drop_table('domains')
    op.execute("DROP TYPE IF EXISTS domain_status_enum")
