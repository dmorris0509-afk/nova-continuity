# backend/tests/helpers.py
import uuid
from backend.ledger.crypto import LocalSigner
from backend.ledger.append import append_event_with_ledger


def make_envelope(entity_type: str, action: str, payload: dict, metadata: dict = None):
    return {
        "id": str(uuid.uuid4()),
        "name": f"{entity_type}.{action}",
        "timestamp": int(__import__("time").time()),
        "payload": payload,
        "metadata": metadata or {},
    }

def create_event_via_append(db_session, signing_key_hex, entity_type, action, payload, metadata=None, signer_id="test-signer"):
    signer = LocalSigner(signing_key_hex)
    env = make_envelope(entity_type, action, payload, metadata)
    event_seq, ledger_seq = append_event_with_ledger(db_session, env, signer, signer_id)
    return event_seq, ledger_seq
