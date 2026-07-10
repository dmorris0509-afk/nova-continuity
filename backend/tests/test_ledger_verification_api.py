# backend/tests/test_ledger_verification_api.py
import json
from backend.tests.helpers import create_event_via_append
from backend.ledger.crypto import canonical_json_bytes, sha256_hex, chain_hash

def test_ledger_verify_range_and_tamper_detection(db_session, test_signing_key_hex):
    s1, _ = create_event_via_append(db_session, test_signing_key_hex, "obj", "create", {"id":"o1"})
    s2, _ = create_event_via_append(db_session, test_signing_key_hex, "obj", "update", {"id":"o1","v":2})

    rows = db_session.execute("SELECT l.seq, l.event_seq, l.prev_hash, l.payload_hash, l.chain_hash, l.signature, l.signer_id, e.payload, l.created_at FROM ledger l JOIN events e ON e.seq = l.event_seq ORDER BY l.seq").fetchall()
    prev_hash = None
    for row in rows:
        seq, event_seq, prev_h, payload_hash, chain_h, signature, signer_id, payload, created_at = row
        if isinstance(payload, str):
            payload_obj = json.loads(payload)
        else:
            payload_obj = payload
        recomputed_payload_hash = sha256_hex(canonical_json_bytes(payload_obj))
        assert recomputed_payload_hash == payload_hash
        recomputed_chain = chain_hash(prev_hash, payload_hash, event_seq, created_at)
        assert recomputed_chain == chain_h
        prev_hash = chain_h

    ev = db_session.execute("SELECT seq, payload FROM events ORDER BY seq LIMIT 1").fetchone()
    ev_seq = ev[0]
    db_session.execute("UPDATE events SET payload = :p WHERE seq = :s", {"p": json.dumps({"id":"o1","v":999}), "s": ev_seq})
    db_session.commit()

    row = db_session.execute("SELECT l.chain_hash, e.payload, l.prev_hash, l.event_seq, l.created_at FROM ledger l JOIN events e ON e.seq = l.event_seq WHERE l.event_seq = :s", {"s": ev_seq}).fetchone()
    stored_chain = row[0]
    payload = row[1]
    prev_hash = row[2]
    event_seq = row[3]
    created_at = row[4]
    if isinstance(payload, str):
        payload_obj = json.loads(payload)
    else:
        payload_obj = payload
    recomputed_payload_hash = sha256_hex(canonical_json_bytes(payload_obj))
    recomputed_chain = chain_hash(prev_hash, recomputed_payload_hash, event_seq, created_at)
    assert recomputed_chain != stored_chain
