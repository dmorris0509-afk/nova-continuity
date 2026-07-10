from sqlalchemy import (
    Column,
    String,
    BigInteger,
    Text,
    LargeBinary,
    Integer,
    JSON,
    ForeignKey,
    TIMESTAMP,
    func,
)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class Event(Base):
    __tablename__ = "events"

    # authoritative ordering for replay and projections
    seq = Column(Integer, primary_key=True, autoincrement=True)

    # external UUID id
    id = Column(String, unique=True, nullable=False)

    # legacy fields kept for compatibility
    timestamp = Column(BigInteger, nullable=False)
    name = Column(String, nullable=False)
    parentId = Column(String, nullable=True)

    # canonical payload and metadata for event sourcing
    payload = Column(JSON, nullable=True)
    metadata = Column(JSON, nullable=True)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), nullable=False)


class Receipt(Base):
    __tablename__ = "receipts"

    id = Column(String, primary_key=True)
    eventId = Column(String, nullable=False)
    status = Column(String, nullable=False)
    details = Column(Text, nullable=False)


class FileEvent(Base):
    __tablename__ = "file_events"

    id = Column(String, primary_key=True)
    eventId = Column(String, nullable=False)
    path = Column(String, nullable=False)
    timestamp = Column(BigInteger, nullable=False)


class LedgerRecord(Base):
    __tablename__ = "ledger"

    seq = Column(Integer, primary_key=True, autoincrement=True)
    event_seq = Column(Integer, ForeignKey("events.seq"), nullable=False)
    prev_hash = Column(String, nullable=True)
    payload_hash = Column(String, nullable=False)
    chain_hash = Column(String, nullable=False)
    signature = Column(LargeBinary, nullable=False)
    signer_id = Column(String, nullable=False)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), nullable=False)
