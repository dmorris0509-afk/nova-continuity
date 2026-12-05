from datetime import datetime, timezone
from sqlalchemy import select, text
from backend.models import Event, LedgerRecord
from backend.ledger.crypto import event_binding_hash, signed_ledger_hash

def lock_ledger_append(db):
    """Serialize PostgreSQL ledger writers for the duration of the transaction."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": 781204613902})


def append_event_with_ledger(db, envelope, signer, signer_id="local-dev", commit=True):
    required = {"id", "name", "timestamp", "payload"}
    missing = required - set(envelope)
    if missing:
        raise ValueError(f"event envelope missing fields: {', '.join(sorted(missing))}")
    if db.execute(select(Event).where(Event.id == str(envelope["id"]))).scalar_one_or_none():
        raise ValueError("event id already exists")
    try:
        # Also protect direct ledger appends that do not pass through CSE.
        lock_ledger_append(db)
        previous = db.execute(select(LedgerRecord).order_by(LedgerRecord.seq.desc()).limit(1)).scalar_one_or_none()
        prev_hash = previous.chain_hash if previous else None
        event = Event(id=str(envelope["id"]), timestamp=int(envelope["timestamp"]), name=str(envelope["name"]), parentId=envelope.get("parentId"), payload=envelope.get("payload"), event_metadata=envelope.get("metadata") or {})
        payload_hash = event_binding_hash(event)
        db.add(event)
        db.flush()
        created_at = datetime.now(timezone.utc)
        record = LedgerRecord(event_seq=event.seq, prev_hash=prev_hash, payload_hash=payload_hash, binding_version=3, chain_hash="0" * 64, signature=b"pending", signer_id=signer_id, created_at=created_at)
        db.add(record)
        db.flush()
        db.refresh(record)
        chain = signed_ledger_hash(prev_hash, payload_hash, event.seq, record.created_at, signer_id, record.binding_version)
        record.chain_hash = chain
        record.signature = signer.sign(chain)
        db.flush()
        result = (event.seq, record.seq)
        if commit:
            db.commit()
        return result
    except Exception:
        db.rollback()
        raise
