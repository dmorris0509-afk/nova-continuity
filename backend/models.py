from sqlalchemy import Column, String, BigInteger, Text, LargeBinary, Integer, JSON, ForeignKey, TIMESTAMP, func
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class Event(Base):
    __tablename__ = "events"
    seq = Column(Integer, primary_key=True, autoincrement=True)
    id = Column(String, unique=True, nullable=False)
    timestamp = Column(BigInteger, nullable=False)
    name = Column(String, nullable=False)
    parentId = Column(String, nullable=True)
    payload = Column(JSON, nullable=True)
    event_metadata = Column("metadata", JSON, nullable=True)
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
    event_seq = Column(Integer, ForeignKey("events.seq"), nullable=False, unique=True)
    prev_hash = Column(String, nullable=True)
    payload_hash = Column(String, nullable=False)
    chain_hash = Column(String, nullable=False, unique=True)
    signature = Column(LargeBinary, nullable=False)
    signer_id = Column(String, nullable=False)
    binding_version = Column(Integer, nullable=False, default=1, server_default="1")
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), nullable=False)

class LegacyEventBaseline(Base):
    __tablename__ = "legacy_event_baselines"
    event_seq = Column(Integer, ForeignKey("events.seq"), primary_key=True)
    event_id = Column(String, nullable=False, unique=True)
    classification = Column(String, nullable=False)
    classified_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), nullable=False)

class IdempotencyRecord(Base):
    __tablename__ = "idempotency_records"
    key = Column(String, primary_key=True)
    request_hash = Column(String, nullable=False)
    event_id = Column(String, ForeignKey("events.id"), nullable=False, unique=True)
    created_at = Column(TIMESTAMP(timezone=True), server_default=func.now(), nullable=False)
