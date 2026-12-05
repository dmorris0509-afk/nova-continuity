"""Add signed ledger, contracts, and idempotency records.

Revision ID: 20261205_01
Revises:
Create Date: 2026-12-05
"""
from alembic import op
import sqlalchemy as sa

revision = "20261205_01"
down_revision = None
branch_labels = None
depends_on = None

def upgrade():
    bind = op.get_bind()
    tables = set(sa.inspect(bind).get_table_names())
    if "events" not in tables:
        op.create_table("events",
            sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("id", sa.String(), nullable=False, unique=True),
            sa.Column("timestamp", sa.BigInteger(), nullable=False),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("parentId", sa.String(), nullable=True),
            sa.Column("payload", sa.JSON(), nullable=True),
            sa.Column("metadata", sa.JSON(), nullable=True),
            sa.Column("created_at", sa.TIMESTAMP(timezone=True), server_default=sa.func.now(), nullable=False))
    if "receipts" not in tables:
        op.create_table("receipts",
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("eventId", sa.String(), nullable=False),
            sa.Column("status", sa.String(), nullable=False),
            sa.Column("details", sa.Text(), nullable=False))
    if "file_events" not in tables:
        op.create_table("file_events",
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("eventId", sa.String(), nullable=False),
            sa.Column("path", sa.String(), nullable=False),
            sa.Column("timestamp", sa.BigInteger(), nullable=False))
    if "ledger" not in tables:
        op.create_table("ledger",
            sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("event_seq", sa.Integer(), sa.ForeignKey("events.seq"), nullable=False, unique=True),
            sa.Column("prev_hash", sa.String(), nullable=True),
            sa.Column("payload_hash", sa.String(), nullable=False),
            sa.Column("chain_hash", sa.String(), nullable=False, unique=True),
            sa.Column("signature", sa.LargeBinary(), nullable=False),
            sa.Column("signer_id", sa.String(), nullable=False),
            sa.Column("created_at", sa.TIMESTAMP(timezone=True), server_default=sa.func.now(), nullable=False))
    if "contracts" not in tables:
        op.create_table("contracts",
            sa.Column("id", sa.String(), primary_key=True),
            sa.Column("name", sa.String(), nullable=False),
            sa.Column("entity_type", sa.String(), nullable=False),
            sa.Column("action", sa.String(), nullable=False),
            sa.Column("schema", sa.JSON(), nullable=False),
            sa.Column("version", sa.Integer(), nullable=False),
            sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.UniqueConstraint("entity_type", "action", "version", name="uq_contract_version"))
        op.create_index("ix_contracts_entity_type", "contracts", ["entity_type"])
        op.create_index("ix_contracts_action", "contracts", ["action"])
    if "idempotency_records" not in tables:
        op.create_table("idempotency_records",
            sa.Column("key", sa.String(), primary_key=True),
            sa.Column("request_hash", sa.String(), nullable=False),
            sa.Column("event_id", sa.String(), sa.ForeignKey("events.id"), nullable=False, unique=True),
            sa.Column("created_at", sa.TIMESTAMP(timezone=True), server_default=sa.func.now(), nullable=False))

def downgrade():
    op.drop_table("idempotency_records")
    op.drop_index("ix_contracts_action", table_name="contracts")
    op.drop_index("ix_contracts_entity_type", table_name="contracts")
    op.drop_table("contracts")
    op.drop_table("ledger")
