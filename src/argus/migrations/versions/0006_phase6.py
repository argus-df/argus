"""Phase 6 : artefacts Windows (registre, navigateurs)

Révision : 0006
Précédente : 0005
"""

import sqlalchemy as sa
from alembic import op

revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('artifact_runs',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('analysis_id', sa.Integer(), nullable=False),
    sa.Column('actor_id', sa.Integer(), nullable=False),
    sa.Column('started_at', sa.String(length=32), nullable=False),
    sa.Column('finished_at', sa.String(length=32), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('image_sha256', sa.String(length=64), nullable=False),
    sa.Column('argus_version', sa.String(length=32), nullable=False),
    sa.Column('regipy_version', sa.String(length=32), nullable=False),
    sa.Column('summary', sa.Text(), nullable=False),
    sa.Column('errors', sa.Text(), nullable=False),
    sa.ForeignKeyConstraint(['actor_id'], ['users.id'], ),
    sa.ForeignKeyConstraint(['analysis_id'], ['analyses.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('artifact_runs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_artifact_runs_analysis_id'), ['analysis_id'], unique=False)

    op.create_table('artifact_records',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('run_id', sa.Integer(), nullable=False),
    sa.Column('source_file_id', sa.Integer(), nullable=False),
    sa.Column('family', sa.String(length=16), nullable=False),
    sa.Column('subject', sa.Text(), nullable=False),
    sa.Column('label', sa.Text(), nullable=False),
    sa.Column('value', sa.Text(), nullable=False),
    sa.Column('ts_ns', sa.BigInteger(), nullable=True),
    sa.Column('ts_kind', sa.String(length=24), nullable=True),
    sa.Column('confidence', sa.String(length=8), nullable=True),
    sa.Column('detail', sa.Text(), nullable=False),
    sa.ForeignKeyConstraint(['run_id'], ['artifact_runs.id'], ),
    sa.ForeignKeyConstraint(['source_file_id'], ['files.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('artifact_records', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_artifact_records_run_id'), ['run_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_artifact_records_ts_ns'), ['ts_ns'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('artifact_records', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_artifact_records_ts_ns'))
        batch_op.drop_index(batch_op.f('ix_artifact_records_run_id'))

    op.drop_table('artifact_records')

    with op.batch_alter_table('artifact_runs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_artifact_runs_analysis_id'))

    op.drop_table('artifact_runs')
