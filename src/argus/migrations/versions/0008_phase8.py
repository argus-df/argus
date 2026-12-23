"""Phase 8 : habilitation à un domaine d'actes sensibles, liée à la certification

Révision : 0008
Précédente : 0007
"""

import sqlalchemy as sa
from alembic import op

revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('habilitations',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('domain', sa.String(length=32), nullable=False),
    sa.Column('certificate', sa.String(length=300), nullable=False),
    sa.Column('granted_by', sa.Integer(), nullable=False),
    sa.Column('granted_at', sa.String(length=32), nullable=False),
    sa.Column('expires_at', sa.String(length=32), nullable=True),
    sa.Column('revoked_at', sa.String(length=32), nullable=True),
    sa.ForeignKeyConstraint(['granted_by'], ['users.id'], ),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('habilitations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_habilitations_user_id'), ['user_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('habilitations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_habilitations_user_id'))

    op.drop_table('habilitations')
