import time
import uuid
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from jsonschema import validate, ValidationError
from backend.contracts import Contract
from backend.config import settings
from backend.models import IdempotencyRecord, Event, LedgerRecord
from backend.ledger.crypto import LocalSigner, canonical_json_bytes, sha256_hex
from backend.ledger.append import append_event_with_ledger, lock_ledger_append
from backend.ledger.trust import require_active_signer

def process_transition(db, transition):
    entity_type, action, payload = transition.get("entity_type"), transition.get("action"), transition.get("payload")
    if not isinstance(entity_type, str) or not entity_type or not isinstance(action, str) or not action:
        raise ValueError("entity_type and action are required")
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    idempotency_key = transition.get("idempotency_key")
    # Acquire the writer lock before checking idempotency. This makes a
    # concurrent retry observe the winner before it can allocate event/ledger
    # sequence values, avoiding rollback-induced gaps in PostgreSQL sequences.
    lock_ledger_append(db)
    request_fingerprint = sha256_hex(canonical_json_bytes({"entity_type": entity_type, "action": action, "payload": payload, "metadata": transition.get("metadata") or {}}))
    if idempotency_key:
        prior = db.get(IdempotencyRecord, idempotency_key)
        if prior:
            if prior.request_hash != request_fingerprint:
                raise ValueError("idempotency key was already used for a different request")
            event = db.execute(select(Event).where(Event.id == prior.event_id)).scalar_one()
            ledger_seq = db.execute(select(LedgerRecord.seq).where(LedgerRecord.event_seq == event.seq)).scalar_one_or_none()
            return {"event_seq": event.seq, "ledger_seq": ledger_seq, "event_id": event.id, "message": "duplicate request; original event returned", "replayed": True}
    contract = db.execute(select(Contract).where(Contract.entity_type == entity_type, Contract.action == action, Contract.active.is_(True)).order_by(Contract.version.desc())).scalars().first()
    if contract is None:
        raise ValueError("no active contract for transition")
    try:
        validate(instance=payload, schema=contract.schema)
    except ValidationError as exc:
        raise ValueError(f"payload violates active contract: {exc.message}") from exc
    if not settings.ledger_signer_key:
        raise RuntimeError("LEDGER_SIGNER_KEY must be configured to authorize transitions")
    signer = LocalSigner(settings.ledger_signer_key)
    signer_id = settings.ledger_signer_id or "local-dev"
    require_active_signer(signer_id, settings.signer_policies)
    trusted_key = settings.trusted_signer_public_keys.get(signer_id)
    if not trusted_key or trusted_key.lower() != signer.public_key_hex().lower():
        raise RuntimeError("active signing key is not present in the trusted signer registry")
    event_id = str(transition.get("request_id") or uuid.uuid4())
    envelope = {"id": event_id, "name": f"{entity_type}.{action}", "timestamp": int(time.time()), "payload": payload, "metadata": {**(transition.get("metadata") or {}), "contract_id": contract.id, "contract_version": contract.version}}
    try:
        event_seq, ledger_seq = append_event_with_ledger(db, envelope, signer, signer_id=signer_id, commit=False)
        if idempotency_key:
            db.add(IdempotencyRecord(key=idempotency_key, request_hash=request_fingerprint, event_id=event_id))
        db.commit()
    except IntegrityError:
        db.rollback()
        if idempotency_key:
            concurrent = db.get(IdempotencyRecord, idempotency_key)
            if concurrent and concurrent.request_hash == request_fingerprint:
                original = db.execute(select(Event).where(Event.id == concurrent.event_id)).scalar_one()
                ledger_seq = db.execute(select(LedgerRecord.seq).where(LedgerRecord.event_seq == original.seq)).scalar_one_or_none()
                return {"event_seq": original.seq, "ledger_seq": ledger_seq, "event_id": original.id, "message": "concurrent duplicate; original event returned", "replayed": True}
        raise ValueError("transition conflicts with an existing event or idempotency key")
    except Exception:
        db.rollback()
        raise
    return {"event_seq": event_seq, "ledger_seq": ledger_seq, "event_id": event_id, "message": "transition recorded", "replayed": False}
