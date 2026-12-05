import time
import uuid
from sqlalchemy import select
from jsonschema import validate, ValidationError
from backend.contracts import Contract
from backend.config import settings
from backend.ledger.crypto import LocalSigner
from backend.ledger.append import append_event_with_ledger

def process_transition(db, transition):
    entity_type, action, payload = transition.get("entity_type"), transition.get("action"), transition.get("payload")
    if not isinstance(entity_type, str) or not entity_type or not isinstance(action, str) or not action:
        raise ValueError("entity_type and action are required")
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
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
    event_id = str(transition.get("request_id") or uuid.uuid4())
    envelope = {"id": event_id, "name": f"{entity_type}.{action}", "timestamp": int(time.time()), "payload": payload, "metadata": {**(transition.get("metadata") or {}), "contract_id": contract.id, "contract_version": contract.version}}
    event_seq, ledger_seq = append_event_with_ledger(db, envelope, signer, signer_id=settings.ledger_signer_id or "local-dev")
    return {"event_seq": event_seq, "ledger_seq": ledger_seq, "event_id": event_id, "message": "transition recorded"}
