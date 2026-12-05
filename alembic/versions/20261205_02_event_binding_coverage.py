"""Bind complete event content and classify pre-ledger historical events.

Revision ID: 20261205_02
Revises: 20261205_01
"""
from alembic import op
import sqlalchemy as sa

revision = "20261205_02"
down_revision = "20261205_01"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    columns = {c["name"] for c in sa.inspect(bind).get_columns("ledger")}
    if "binding_version" not in columns:
        with op.batch_alter_table("ledger") as batch:
            batch.add_column(sa.Column("binding_version", sa.Integer(), nullable=False, server_default="1"))

    tables = set(sa.inspect(bind).get_table_names())
    if "legacy_event_baselines" not in tables:
        op.create_table(
            "legacy_event_baselines",
            sa.Column("event_seq", sa.Integer(), sa.ForeignKey("events.seq"), primary_key=True),
            sa.Column("event_id", sa.String(), nullable=False, unique=True),
            sa.Column("classification", sa.String(), nullable=False),
            sa.Column("classified_at", sa.TIMESTAMP(timezone=True), server_default=sa.func.now(), nullable=False),
        )
    # Do not silently sign historical events during migration. Preserve them as
    # explicitly identified unsigned legacy records; verification reports this
    # as incomplete cryptographic coverage until a separately authorized
    # archival/backfill process resolves them.
    op.execute(sa.text("""
        INSERT INTO legacy_event_baselines (event_seq, event_id, classification)
        SELECT e.seq, e.id, 'pre-ledger-unsigned'
        FROM events e
        LEFT JOIN ledger l ON l.event_seq = e.seq
        LEFT JOIN legacy_event_baselines b ON b.event_seq = e.seq
        WHERE l.event_seq IS NULL AND b.event_seq IS NULL
    """))


def downgrade():
    # Dropping the baseline would erase the distinction between known legacy
    # history and an unexpected missing ledger row. Refuse silent rollback.
    raise RuntimeError(
        "20261205_02 is intentionally non-reversible: preserve legacy event "
        "classification and use a reviewed forward migration instead"
    )
