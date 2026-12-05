import pytest
from backend.ledger.append import append_event_with_ledger
from backend.ledger.crypto import LocalSigner, event_binding_hash, signed_ledger_hash
from nacl.signing import VerifyKey

def test_tamper_payload_breaks_verification(db_session, test_signing_key_hex):
    signer = LocalSigner(test_signing_key_hex)
    envelope = {
        "id": "22222222-2222-2222-2222-222222222222",
        "name": "test.entity.create",
        "timestamp": 1234567890,
        "payload": {"value": 1},
        "metadata": {},
    }
    event_seq, ledger_seq = append_event_with_ledger(db_session, envelope, signer, signer_id="test-signer")

    from backend.models import LedgerRecord, Event
    ledger_row = db_session.query(LedgerRecord).filter_by(event_seq=event_seq).one()
    ev = db_session.query(Event).filter_by(seq=event_seq).one()
    ev.payload = {"value": 999}
    db_session.commit()

    from backend.ledger.crypto import chain_hash
    payload_hash = event_binding_hash(ev)
    vk = VerifyKey(bytes.fromhex(signer.public_key_hex()))
    new_chain = signed_ledger_hash(ledger_row.prev_hash, payload_hash, ledger_row.event_seq, ledger_row.created_at, ledger_row.signer_id, ledger_row.binding_version)
    # verification should fail when comparing signature against tampered chain
    with pytest.raises(Exception):
        vk.verify(bytes.fromhex(new_chain), ledger_row.signature)
