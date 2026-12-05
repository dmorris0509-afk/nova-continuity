# backend/tests/test_consumer_offsets.py
from backend.tests.helpers import create_event_via_append

def test_consumer_offsets_resume(db_session, test_signing_key_hex):
    db_session.execute("""
    CREATE TABLE IF NOT EXISTS consumer_offsets (
        consumer_name TEXT PRIMARY KEY,
        last_seq INTEGER
    )
    """)
    db_session.commit()

    create_event_via_append(db_session, test_signing_key_hex, "item", "create", {"id":"i1"})
    create_event_via_append(db_session, test_signing_key_hex, "item", "update", {"id":"i1", "v":2})
    create_event_via_append(db_session, test_signing_key_hex, "item", "update", {"id":"i1", "v":3})

    events = db_session.execute("SELECT seq FROM events ORDER BY seq").fetchall()
    last_seq_before_resume = events[-1][0]
    db_session.execute("INSERT INTO consumer_offsets(consumer_name, last_seq) VALUES(:n,:s)", {"n":"consumerA","s":last_seq_before_resume})
    db_session.commit()

    create_event_via_append(db_session, test_signing_key_hex, "item", "update", {"id":"i1", "v":4})
    create_event_via_append(db_session, test_signing_key_hex, "item", "update", {"id":"i1", "v":5})

    offset_row = db_session.execute("SELECT last_seq FROM consumer_offsets WHERE consumer_name='consumerA'").fetchone()
    last_seq = offset_row[0]
    new_events = db_session.execute("SELECT seq, name, payload FROM events WHERE seq > :s ORDER BY seq", {"s": last_seq}).fetchall()
    assert len(new_events) == 2
    new_last = new_events[-1][0]
    db_session.execute("UPDATE consumer_offsets SET last_seq = :s WHERE consumer_name='consumerA'", {"s": new_last})
    db_session.commit()
    updated = db_session.execute("SELECT last_seq FROM consumer_offsets WHERE consumer_name='consumerA'").fetchone()
    assert updated[0] == new_last
