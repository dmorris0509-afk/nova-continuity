import pytest
from backend.contracts import Contract
from backend.cse.service import process_transition

def test_contract_validation_and_versioning(db_session, test_signing_key_hex):
    c1 = Contract(id="c-1", name="test", entity_type="widget", action="create", schema={"type":"object","properties":{"x":{"type":"integer"}}}, version=1, active=True)
    db_session.add(c1)
    db_session.commit()

    transition = {"entity_type":"widget", "action":"create", "payload":{"x": 10}, "metadata":{}}
    res = process_transition(db_session, transition)
    assert "event_seq" in res

    with pytest.raises(Exception):
        transition_bad = {"entity_type":"widget", "action":"create", "payload":{"x":"not-int"}, "metadata":{}}
        process_transition(db_session, transition_bad)

    c1.active = False
    db_session.add(c1)
    c2 = Contract(id="c-2", name="test-v2", entity_type="widget", action="create", schema={"type":"object","properties":{"x":{"type":"integer"}, "y":{"type":"string"}},"required":["y"]}, version=2, active=True)
    db_session.add(c2)
    db_session.commit()

    with pytest.raises(Exception):
        transition_missing_y = {"entity_type":"widget","action":"create","payload":{"x":1},"metadata":{}}
        process_transition(db_session, transition_missing_y)

    transition_with_y = {"entity_type":"widget","action":"create","payload":{"x":1,"y":"ok"},"metadata":{}}
    res2 = process_transition(db_session, transition_with_y)
    assert "event_seq" in res2
