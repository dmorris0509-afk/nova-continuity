import pytest
from nacl.signing import VerifyKey
from backend.contracts import Contract
from backend.cse.service import process_transition
from backend.ledger.verify import verify_ledger
from backend.models import Event, LedgerRecord

def _setup_contract(db):
    db.add(Contract(id="contract-1", name="widget create", entity_type="widget", action="create", schema={"type":"object","properties":{"x":{"type":"integer"}},"required":["x"],"additionalProperties":False}, version=1, active=True))
    db.commit()

def test_idempotency_returns_original_and_rejects_key_reuse(db_session):
    _setup_contract(db_session)
    req = {"entity_type":"widget","action":"create","payload":{"x":1},"idempotency_key":"key-001"}
    first = process_transition(db_session, req)
    replay = process_transition(db_session, req)
    assert first["event_id"] == replay["event_id"]
    assert replay["replayed"] is True
    assert db_session.query(Event).count() == 1
    changed = {**req, "payload":{"x":2}}
    with pytest.raises(ValueError, match="different request"):
        process_transition(db_session, changed)

def test_verifier_accepts_valid_chain_and_detects_payload_tampering(db_session, test_signing_key_hex):
    from backend.ledger.crypto import LocalSigner
    signer = LocalSigner(test_signing_key_hex)
    _setup_contract(db_session)
    req = {"entity_type":"widget","action":"create","payload":{"x":3}}
    process_transition(db_session, req)
    valid = verify_ledger(db_session, signer.public_key_hex())
    assert valid["valid"] is True
    assert valid["verified_records"] == 1
    event = db_session.query(Event).one()
    event.payload = {"x":999}
    db_session.commit()
    invalid = verify_ledger(db_session, signer.public_key_hex())
    assert invalid["valid"] is False
    assert invalid["reason"] == "payload hash mismatch"

def test_verifier_rejects_invalid_signature(db_session, test_signing_key_hex):
    from backend.ledger.crypto import LocalSigner
    from backend.ledger.append import append_event_with_ledger
    signer = LocalSigner(test_signing_key_hex)
    append_event_with_ledger(db_session, {"id":"ev-1","name":"test","timestamp":1,"payload":{"a":1}}, signer)
    row = db_session.query(LedgerRecord).one()
    row.signature = b"bad-signature"
    db_session.commit()
    result = verify_ledger(db_session, signer.public_key_hex())
    assert result["valid"] is False
    assert result["reason"] == "signature invalid"

def test_http_transition_idempotency_and_ledger_verification(client, db_session):
    from backend.config import settings
    from backend.ledger.crypto import LocalSigner
    settings.ledger_signer_key = __import__('backend.tests.conftest', fromlist=['test_signing_key_hex']).test_signing_key_hex.__wrapped__()
    signer = LocalSigner(settings.ledger_signer_key)
    db_session.add(Contract(id="http-contract", name="http widget", entity_type="widget", action="create", schema={"type":"object","properties":{"x":{"type":"integer"}},"required":["x"]}, version=1, active=True))
    db_session.commit()
    body = {"entity_type":"widget","action":"create","payload":{"x":7},"idempotency_key":"http-key-1"}
    first = client.post("/cse/transition", json=body)
    second = client.post("/cse/transition", json=body)
    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json()["event_id"] == second.json()["event_id"]
    assert second.json()["replayed"] is True
    verified = client.get("/ledger/verify")
    assert verified.status_code == 200
    assert verified.json()["valid"] is True
