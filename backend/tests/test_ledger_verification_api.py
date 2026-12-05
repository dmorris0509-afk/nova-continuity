from backend.tests.helpers import create_event_via_append
from backend.ledger.crypto import event_binding_hash, chain_hash
from backend.ledger.verify import verify_ledger
from backend.models import Event, LedgerRecord


@__import__("pytest").mark.parametrize("field,value", [
    ("id", "tampered-id"),
    ("timestamp", 999999),
    ("name", "Tampered.Event"),
    ("parentId", "tampered-parent"),
    ("payload", {"id": "o1", "v": 999}),
    ("event_metadata", {"origin": "tampered"}),
])
def test_ledger_verify_range_and_tamper_detection(db_session, test_signing_key_hex, field, value):
    from backend.ledger.crypto import LocalSigner
    s1, _ = create_event_via_append(db_session, test_signing_key_hex, "obj", "create", {"id": "o1"}, metadata={"origin": "test"})
    s2, _ = create_event_via_append(db_session, test_signing_key_hex, "obj", "update", {"id": "o1", "v": 2})
    signer = LocalSigner(test_signing_key_hex)
    assert verify_ledger(db_session, {"test-signer": signer.public_key_hex()})["valid"] is True
    rows = db_session.execute(__import__("sqlalchemy").select(LedgerRecord, Event).join(Event, Event.seq == LedgerRecord.event_seq).order_by(LedgerRecord.seq)).all()
    prev_hash = None
    for record, event in rows:
        assert event_binding_hash(event) == record.payload_hash
        assert chain_hash(prev_hash, record.payload_hash, event.seq, record.created_at) == record.chain_hash
        prev_hash = record.chain_hash

    first_event = db_session.get(Event, s1)
    setattr(first_event, field, value)
    db_session.commit()
    invalid = verify_ledger(db_session, {"test-signer": signer.public_key_hex()})
    assert invalid["valid"] is False
    assert invalid["reason"] == "event binding hash mismatch"


def test_verifier_rejects_event_without_ledger_record(db_session, test_signing_key_hex):
    event = Event(id="unledgered", timestamp=1, name="Unledgered", payload={"x": 1}, event_metadata={})
    db_session.add(event)
    db_session.commit()
    from backend.ledger.crypto import LocalSigner
    signer = LocalSigner(test_signing_key_hex)
    result = verify_ledger(db_session, {"test-signer": signer.public_key_hex()})
    assert result["valid"] is False
    assert result["reason"] == "event missing ledger entry"


def test_verifier_reports_classified_legacy_events_as_incomplete(db_session, test_signing_key_hex):
    from backend.models import LegacyEventBaseline
    event = Event(id="legacy-unledgered", timestamp=1, name="Legacy", payload=None, event_metadata={})
    db_session.add(event)
    db_session.flush()
    db_session.add(LegacyEventBaseline(event_seq=event.seq, event_id=event.id, classification="pre-ledger-unsigned"))
    db_session.commit()
    from backend.ledger.crypto import LocalSigner
    signer = LocalSigner(test_signing_key_hex)
    result = verify_ledger(db_session, {"test-signer": signer.public_key_hex()})
    assert result["valid"] is False
    assert result["reason"] == "legacy unsigned events classified outside signed ledger"
