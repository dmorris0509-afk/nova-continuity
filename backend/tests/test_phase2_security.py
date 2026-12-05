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
    valid = verify_ledger(db_session, {"test-signer": signer.public_key_hex()})
    assert valid["valid"] is True
    assert valid["verified_records"] == 1
    event = db_session.query(Event).one()
    event.payload = {"x":999}
    db_session.commit()
    invalid = verify_ledger(db_session, {"test-signer": signer.public_key_hex()})
    assert invalid["valid"] is False
    assert invalid["reason"] == "event binding hash mismatch"

def test_verifier_rejects_invalid_signature(db_session, test_signing_key_hex):
    from backend.ledger.crypto import LocalSigner
    from backend.ledger.append import append_event_with_ledger
    signer = LocalSigner(test_signing_key_hex)
    append_event_with_ledger(db_session, {"id":"ev-1","name":"test","timestamp":1,"payload":{"a":1}}, signer, signer_id="test-signer")
    row = db_session.query(LedgerRecord).one()
    row.signature = b"bad-signature"
    db_session.commit()
    result = verify_ledger(db_session, {"test-signer": signer.public_key_hex()})
    assert result["valid"] is False
    assert result["reason"] == "signature invalid"

def test_http_transition_idempotency_and_ledger_verification(client, db_session, test_signing_key_hex):
    from backend.config import settings
    from backend.ledger.crypto import LocalSigner
    settings.ledger_signer_key = test_signing_key_hex
    signer = LocalSigner(settings.ledger_signer_key)
    settings.trusted_signer_public_keys = {"test-signer": signer.public_key_hex()}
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

def test_api_rejects_missing_or_invalid_bearer_token(client):
    from fastapi.testclient import TestClient
    import backend.main as mainmod
    with TestClient(mainmod.app) as unauthenticated:
        response = unauthenticated.post("/events", json={"name":"unauthorized"})
        assert response.status_code == 401
    with TestClient(mainmod.app, headers={"Authorization":"Bearer wrong-token"}) as invalid:
        response = invalid.post("/events", json={"name":"unauthorized"})
        assert response.status_code == 401

def test_file_policy_rejects_unsupported_extension_and_symlink_escape(client, tmp_path):
    from pathlib import Path
    import backend.main as mainmod
    outside = tmp_path / "outside.txt"
    outside.write_text("do not read", encoding="utf-8")
    workspace = Path(mainmod.BASE_WORKSPACE)
    link = workspace / "escape.txt"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable on this filesystem")
    denied_ext = client.post("/file/save", json={"path":"notes.bin", "content":"x"})
    assert denied_ext.status_code == 400
    denied_link = client.post("/file/save", json={"path":"escape.txt", "content":"overwrite"})
    assert denied_link.status_code == 400
    assert outside.read_text(encoding="utf-8") == "do not read"

def test_transition_accepts_idempotency_header(client, db_session):
    db_session.add(Contract(id="header-contract", name="header widget", entity_type="widget", action="create", schema={"type":"object","properties":{"x":{"type":"integer"}},"required":["x"]}, version=1, active=True))
    db_session.commit()
    body = {"entity_type":"widget","action":"create","payload":{"x":8}}
    first = client.post("/cse/transition", json=body, headers={"Idempotency-Key":"header-key"})
    replay = client.post("/cse/transition", json=body, headers={"Idempotency-Key":"header-key"})
    assert first.status_code == replay.status_code == 200
    assert first.json()["event_id"] == replay.json()["event_id"]
    mismatch = client.post("/cse/transition", json={**body,"idempotency_key":"other"}, headers={"Idempotency-Key":"header-key"})
    assert mismatch.status_code == 422

def test_production_mode_fails_closed_without_auth_configuration(client, monkeypatch):
    from backend.config import settings
    import backend.main as mainmod
    monkeypatch.setattr(settings, "api_auth_token", None)
    monkeypatch.setattr(settings, "env", "production")
    response = client.get("/events")
    assert response.status_code == 503


def test_scope_limited_token_cannot_write(client, monkeypatch):
    from backend.config import settings
    from fastapi.testclient import TestClient
    import backend.main as mainmod
    monkeypatch.setattr(settings, "api_tokens", {"reader-token": ["events:read"]})
    monkeypatch.setattr(settings, "api_auth_token", None)
    with TestClient(mainmod.app, headers={"Authorization": "Bearer reader-token"}) as reader:
        assert reader.get("/events").status_code == 200
        assert reader.post("/events", json={"name": "forbidden"}).status_code == 403


def test_ledger_verifier_requires_trusted_signer_registry(db_session, test_signing_key_hex):
    from backend.ledger.append import append_event_with_ledger
    from backend.ledger.crypto import LocalSigner
    signer = LocalSigner(test_signing_key_hex)
    append_event_with_ledger(db_session, {"id":"untrusted-event","name":"test","timestamp":2,"payload":{"x":1}}, signer, signer_id="unknown-signer")
    result = verify_ledger(db_session, {"test-signer": signer.public_key_hex()})
    assert result["valid"] is False
    assert result["reason"] == "untrusted signer"
