"""Acquisition : empreintes de la source (md5, sha1, sha256) stockées dans l'enregistrement

Révision : 0009
Précédente : 0008
"""

import sqlalchemy as sa
from alembic import op

revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('acquisitions', schema=None) as batch_op:
        batch_op.add_column(sa.Column('source_md5', sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column('source_sha1', sa.String(length=40), nullable=True))
        batch_op.add_column(sa.Column('source_sha256', sa.String(length=64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('acquisitions', schema=None) as batch_op:
        batch_op.drop_column('source_sha256')
        batch_op.drop_column('source_sha1')
        batch_op.drop_column('source_md5')
