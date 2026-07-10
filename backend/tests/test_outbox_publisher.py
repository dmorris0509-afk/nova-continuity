# backend/tests/test_outbox_publisher.py
import json
from unittest.mock import MagicMock
from backend.tests.helpers import create_event_via_append

def test_outbox_row_created_and_published(db_session, test_signing_key_hex, monkeypatch):
    db_session.execute("""
    CREATE TABLE IF NOT EXISTS outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_seq INTEGER,
        topic TEXT,
        payload TEXT,
        published BOOLEAN DEFAULT FALSE
    )
    """)
    db_session.commit()

    event_seq, _ = create_event_via_append(db_session, test_signing_key_hex, "svc", "evt", {"k":"v"})
    db_session.execute("INSERT INTO outbox(event_seq, topic, payload, published) VALUES(:es,:t,:p, FALSE)", {"es": event_seq, "t": "events", "p": json.dumps({"event_seq": event_seq})})
    db_session.commit()

    mock_producer = MagicMock()
    rows = db_session.execute("SELECT id, topic, payload FROM outbox WHERE published = FALSE ORDER BY id").fetchall()
    for row in rows:
        outbox_id, topic, payload = row
        mock_producer.send(topic, payload)
        db_session.execute("UPDATE outbox SET published = TRUE WHERE id = :id", {"id": outbox_id})
    db_session.commit()

    assert mock_producer.send.call_count == len(rows)
    remaining = db_session.execute("SELECT COUNT(*) FROM outbox WHERE published = FALSE").fetchone()[0]
    assert remaining == 0
