from sqlalchemy.orm import declarative_base
from sqlalchemy import Column, String, BigInteger, Text, LargeBinary, Integer

Base = declarative_base()


class Event(Base):
    __tablename__ = "events"

    id = Column(String, primary_key=True)
    timestamp = Column(BigInteger, nullable=False)
    name = Column(String, nullable=False)
    parentId = Column(String, nullable=True)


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
    event_id = Column(String, nullable=False)
    prev_hash = Column(String, nullable=True)
    payload_hash = Column(String, nullable=False)
    signature = Column(LargeBinary, nullable=False)
    signer_id = Column(String, nullable=True)
    timestamp = Column(BigInteger, nullable=False)
