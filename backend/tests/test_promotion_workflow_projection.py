# backend/tests/test_promotion_workflow_projection.py
from backend.tests.helpers import create_event_via_append
import json

def test_promotion_workflow_projection(db_session, test_signing_key_hex):
    db_session.execute("""
    CREATE TABLE IF NOT EXISTS promotions_projection (
        promotion_id TEXT PRIMARY KEY,
        status TEXT,
        approvals INTEGER DEFAULT 0,
        executed BOOLEAN DEFAULT FALSE
    )
    """)
    db_session.commit()

    create_event_via_append(db_session, test_signing_key_hex, "promotion", "requested", {"promotion_id":"p1","artifact":"a1"})
    create_event_via_append(db_session, test_signing_key_hex, "promotion", "approved", {"promotion_id":"p1","approver":"alice"})
    create_event_via_append(db_session, test_signing_key_hex, "promotion", "approved", {"promotion_id":"p1","approver":"bob"})
    create_event_via_append(db_session, test_signing_key_hex, "promotion", "executed", {"promotion_id":"p1","executor":"cle"})

    events = db_session.execute("SELECT seq, name, payload FROM events WHERE name LIKE 'promotion.%' ORDER BY seq").fetchall()
    for seq, name, payload in events:
        if isinstance(payload, str):
            p = json.loads(payload)
        else:
            p = payload
        parts = name.split('.')
        if parts[1] == 'requested':
            db_session.execute("INSERT INTO promotions_projection(promotion_id, status, approvals, executed) VALUES(:id, 'requested', 0, FALSE)", {"id": p["promotion_id"]})
        elif parts[1] == 'approved':
            db_session.execute("UPDATE promotions_projection SET approvals = approvals + 1, status = 'pending' WHERE promotion_id = :id", {"id": p["promotion_id"]})
            row = db_session.execute("SELECT approvals FROM promotions_projection WHERE promotion_id = :id", {"id": p["promotion_id"]}).fetchone()
            if row and row[0] >= 2:
                db_session.execute("UPDATE promotions_projection SET status = 'approved' WHERE promotion_id = :id", {"id": p["promotion_id"]})
        elif parts[1] == 'executed':
            db_session.execute("UPDATE promotions_projection SET executed = TRUE, status = 'executed' WHERE promotion_id = :id", {"id": p["promotion_id"]})
    db_session.commit()

    row = db_session.execute("SELECT status, approvals, executed FROM promotions_projection WHERE promotion_id = 'p1'").fetchone()
    assert row is not None
    assert row[0] == 'executed'
    assert row[1] >= 2
    assert bool(row[2]) is True
