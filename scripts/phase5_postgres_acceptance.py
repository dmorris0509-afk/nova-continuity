import uuid
from backend.config import settings
from backend.db import SessionLocal
from backend.contracts import Contract
from backend.cse.service import process_transition
from backend.ledger.crypto import LocalSigner
from backend.ledger.verify import verify_ledger

run_id = uuid.uuid4().hex
entity_type = f"acceptance-{run_id}"
signer = LocalSigner(settings.ledger_signer_key)
settings.trusted_signer_public_keys = {settings.ledger_signer_id: signer.public_key_hex()}
db = SessionLocal()
try:
    db.add(Contract(
        id=f"pg-contract-{run_id}",
        name="PostgreSQL acceptance",
        entity_type=entity_type,
        action="create",
        schema={"type":"object","properties":{"proof":{"type":"string"}},"required":["proof"],"additionalProperties":False},
        version=1,
        active=True,
    ))
    db.commit()
    request = {
        "entity_type": entity_type,
        "action": "create",
        "payload": {"proof": "postgres-transactional-ledger"},
        "idempotency_key": f"pg-acceptance-{run_id}",
    }
    first = process_transition(db, request)
    replay = process_transition(db, request)
    assert first["event_id"] == replay["event_id"] and replay["replayed"] is True
    verification = verify_ledger(db, settings.trusted_signer_public_keys)
    assert verification["valid"] is True, verification
    print({
        "first": first,
        "replay": replay,
        "verification": verification,
        "acceptance": "PASS",
    })
finally:
    db.close()
