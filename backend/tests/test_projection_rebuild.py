import json
from backend.tests.helpers import create_event_via_append, make_envelope

def test_projection_rebuild_and_idempotency(db_session, test_signing_key_hex):
    e1, _ = create_event_via_append(db_session, test_signing_key_hex, "artifact", "created", {"artifact_id":"a1","version":1})
    e2, _ = create_event_via_append(db_session, test_signing_key_hex, "artifact", "updated", {"artifact_id":"a1","version":2})
    e3, _ = create_event_via_append(db_session, test_signing_key_hex, "artifact", "promoted", {"artifact_id":"a1","env":"staging"})

    db_session.execute("""
    CREATE TABLE IF NOT EXISTS artifacts_projection (
        artifact_id TEXT PRIMARY KEY,
        version INTEGER,
        env TEXT
    )
    """)
    db_session.commit()

    events = db_session.execute("SELECT seq, name, payload FROM events ORDER BY seq").fetchall()
    for seq, name, payload in events:
        if isinstance(payload, str):
            p = json.loads(payload)
        else:
            p = payload
        parts = name.split('.')
        if parts[1] == 'created':
            db_session.execute("INSERT INTO artifacts_projection(artifact_id, version, env) VALUES(:id,:v,:env)",
                               {"id": p["artifact_id"], "v": p.get("version", 1), "env": None})
        elif parts[1] == 'updated':
            db_session.execute("UPDATE artifacts_projection SET version = :v WHERE artifact_id = :id",
                               {"id": p["artifact_id"], "v": p.get("version")})
        elif parts[1] == 'promoted':
            db_session.execute("UPDATE artifacts_projection SET env = :env WHERE artifact_id = :id",
                               {"id": p["artifact_id"], "env": p.get("env")})
    db_session.commit()

    row = db_session.execute("SELECT artifact_id, version, env FROM artifacts_projection WHERE artifact_id = 'a1'").fetchone()
    assert row is not None
    assert row[1] == 2
    assert row[2] == 'staging'

    db_session.execute("UPDATE artifacts_projection SET version = 999 WHERE artifact_id = 'a1'")
    db_session.commit()
    row_corrupt = db_session.execute("SELECT version FROM artifacts_projection WHERE artifact_id='a1'").fetchone()
    assert row_corrupt[0] == 999

    db_session.execute("DELETE FROM artifacts_projection")
    db_session.commit()

    events = db_session.execute("SELECT seq, name, payload FROM events ORDER BY seq").fetchall()
    for seq, name, payload in events:
        if isinstance(payload, str):
            p = json.loads(payload)
        else:
            p = payload
        parts = name.split('.')
        if parts[1] == 'created':
            db_session.execute("INSERT INTO artifacts_projection(artifact_id, version, env) VALUES(:id,:v,:env)",
                               {"id": p["artifact_id"], "v": p.get("version", 1), "env": None})
        elif parts[1] == 'updated':
            db_session.execute("UPDATE artifacts_projection SET version = :v WHERE artifact_id = :id",
                               {"id": p["artifact_id"], "v": p.get("version")})
        elif parts[1] == 'promoted':
            db_session.execute("UPDATE artifacts_projection SET env = :env WHERE artifact_id = :id",
                               {"id": p["artifact_id"], "env": p.get("env")})
    db_session.commit()

    row_after_replay = db_session.execute("SELECT version, env FROM artifacts_projection WHERE artifact_id='a1'").fetchone()
    assert row_after_replay[0] == 2
    assert row_after_replay[1] == 'staging'

    for seq, name, payload in events:
        if isinstance(payload, str):
            p = json.loads(payload)
        else:
            p = payload
        parts = name.split('.')
        if parts[1] == 'created':
            db_session.execute("INSERT OR IGNORE INTO artifacts_projection(artifact_id, version, env) VALUES(:id,:v,:env)",
                               {"id": p["artifact_id"], "v": p.get("version", 1), "env": None})
        elif parts[1] == 'updated':
            db_session.execute("UPDATE artifacts_projection SET version = :v WHERE artifact_id = :id",
                               {"id": p["artifact_id"], "v": p.get("version")})
        elif parts[1] == 'promoted':
            db_session.execute("UPDATE artifacts_projection SET env = :env WHERE artifact_id = :id",
                               {"id": p["artifact_id"], "env": p.get("env")})
    db_session.commit()

    row_after_second = db_session.execute("SELECT version, env FROM artifacts_projection WHERE artifact_id='a1'").fetchone()
    assert row_after_second[0] == 2
    assert row_after_second[1] == 'staging'
