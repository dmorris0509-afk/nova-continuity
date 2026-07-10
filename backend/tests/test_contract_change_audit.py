# backend/tests/test_contract_change_audit.py
from backend.contracts import Contract
from backend.tests.helpers import create_event_via_append

def test_contract_create_updates_events_and_ledger(db_session, test_signing_key_hex):
    c = Contract(id="ctr-1", name="promote", entity_type="promotion", action="request", schema={"type":"object","properties":{"artifact":{"type":"string"}}}, version=1, active=True)
    db_session.add(c)
    db_session.commit()

    from backend.ledger.crypto import LocalSigner
    from backend.ledger.append import append_event_with_ledger
    signer = LocalSigner(test_signing_key_hex)
    env = {
        "id": "ctr-event-1",
        "name": "contract.created",
        "timestamp": int(__import__("time").time()),
        "payload": {"contract_id": "ctr-1", "version": 1},
        "metadata": {}
    }
    evt_seq, ledger_seq = append_event_with_ledger(db_session, env, signer, signer_id="gov-signer")
    ev = db_session.execute("SELECT seq, name, payload FROM events WHERE seq = :s", {"s": evt_seq}).fetchone()
    assert ev is not None
    ln = db_session.execute("SELECT seq, event_seq, chain_hash FROM ledger WHERE event_seq = :s", {"s": evt_seq}).fetchone()
    assert ln is not None
