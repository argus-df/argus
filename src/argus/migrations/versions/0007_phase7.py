"""Phase 7 : acquisition d'un disque physique (E01 via ewfacquire, RAW via dc3dd)

Révision : 0007
Précédente : 0006
"""

import sqlalchemy as sa
from alembic import op

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # La demande d'acquisition porte sa cible (source, format, scellé…) dans Approval.params.
    with op.batch_alter_table('approvals', schema=None) as batch_op:
        batch_op.add_column(sa.Column('params', sa.Text(), nullable=False, server_default="{}"))

    op.create_table('acquisitions',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('case_id', sa.Integer(), nullable=False),
    sa.Column('approval_id', sa.Integer(), nullable=False),
    sa.Column('actor_id', sa.Integer(), nullable=False),
    sa.Column('started_at', sa.String(length=32), nullable=False),
    sa.Column('finished_at', sa.String(length=32), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('source', sa.Text(), nullable=False),
    sa.Column('source_kind', sa.String(length=8), nullable=False),
    sa.Column('fmt', sa.String(length=8), nullable=False),
    sa.Column('write_blocker', sa.Text(), nullable=False),
    sa.Column('device_model', sa.String(length=200), nullable=True),
    sa.Column('device_serial', sa.String(length=200), nullable=True),
    sa.Column('device_size', sa.BigInteger(), nullable=True),
    sa.Column('smart', sa.Text(), nullable=True),
    sa.Column('tool', sa.String(length=32), nullable=False),
    sa.Column('tool_version', sa.String(length=64), nullable=False),
    sa.Column('argus_version', sa.String(length=32), nullable=False),
    sa.Column('source_size', sa.BigInteger(), nullable=False),
    sa.Column('out_path', sa.Text(), nullable=True),
    sa.Column('out_segments', sa.Text(), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=True),
    sa.Column('sha512', sa.String(length=128), nullable=True),
    sa.Column('acquired_md5', sa.String(length=32), nullable=True),
    sa.Column('acquired_sha1', sa.String(length=40), nullable=True),
    sa.Column('verify_status', sa.String(length=16), nullable=True),
    sa.Column('evidence_id', sa.Integer(), nullable=True),
    sa.Column('errors', sa.Text(), nullable=False),
    sa.ForeignKeyConstraint(['actor_id'], ['users.id'], ),
    sa.ForeignKeyConstraint(['approval_id'], ['approvals.id'], ),
    sa.ForeignKeyConstraint(['case_id'], ['cases.id'], ),
    sa.ForeignKeyConstraint(['evidence_id'], ['evidence.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('acquisitions', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_acquisitions_case_id'), ['case_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('acquisitions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_acquisitions_case_id'))

    op.drop_table('acquisitions')

    with op.batch_alter_table('approvals', schema=None) as batch_op:
        batch_op.drop_column('params')
