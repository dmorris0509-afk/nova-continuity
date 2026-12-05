import uuid
from datetime import datetime, timezone
from sqlalchemy import select
from backend.models import Event, LedgerRecord
from backend.ledger.crypto import canonical_json_bytes, sha256_hex, chain_hash

def append_event_with_ledger(db, envelope, signer, signer_id="local-dev"):
    required = {"id", "name", "timestamp", "payload"}
    missing = required - set(envelope)
    if missing:
        raise ValueError(f"event envelope missing fields: {', '.join(sorted(missing))}")
    if db.execute(select(Event).where(Event.id == str(envelope["id"]))).scalar_one_or_none():
        raise ValueError("event id already exists")
    try:
        payload_hash = sha256_hex(canonical_json_bytes(envelope.get("payload")))
        previous = db.execute(select(LedgerRecord).order_by(LedgerRecord.seq.desc()).limit(1)).scalar_one_or_none()
        prev_hash = previous.chain_hash if previous else None
        event = Event(id=str(envelope["id"]), timestamp=int(envelope["timestamp"]), name=str(envelope["name"]), parentId=envelope.get("parentId"), payload=envelope.get("payload"), event_metadata=envelope.get("metadata") or {})
        db.add(event)
        db.flush()
        created_at = datetime.now(timezone.utc)
        chain = chain_hash(prev_hash, payload_hash, event.seq, created_at)
        record = LedgerRecord(event_seq=event.seq, prev_hash=prev_hash, payload_hash=payload_hash, chain_hash=chain, signature=signer.sign(chain), signer_id=signer_id, created_at=created_at)
        db.add(record)
        db.flush()
        result = (event.seq, record.seq)
        db.commit()
        return result
    except Exception:
        db.rollback()
        raise
