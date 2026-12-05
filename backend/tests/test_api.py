import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import backend.main as main


def _init_schema(conn: sqlite3.Connection):
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                timestamp INTEGER NOT NULL,
                name TEXT NOT NULL,
                parentId TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS receipts (
                id TEXT PRIMARY KEY,
                eventId TEXT NOT NULL,
                status TEXT NOT NULL,
                details TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS file_events (
                id TEXT PRIMARY KEY,
                eventId TEXT NOT NULL,
                path TEXT NOT NULL,
                timestamp INTEGER NOT NULL
            )
            """
        )


@pytest.fixture
def client(tmp_path, db_session):
    from backend.db import get_db
    def override_get_db():
        yield db_session
    main.app.dependency_overrides[get_db] = override_get_db
    ws = tmp_path / "workspace"
    ws.mkdir()
    main.BASE_WORKSPACE = ws
    with TestClient(main.app, headers={"Authorization": "Bearer test-api-token"}) as c:
        yield c
    main.app.dependency_overrides.clear()


def test_create_and_list_and_lineage(client):
    # create root event
    r = client.post("/events", json={"name": "RootEvent"})
    assert r.status_code == 200
    root = r.json()
    assert "id" in root
    root_id = root["id"]

    # create child event
    r = client.post("/events", json={"name": "ChildEvent", "parentId": root_id})
    assert r.status_code == 200
    child = r.json()
    child_id = child["id"]

    # list events
    r = client.get("/events")
    assert r.status_code == 200
    events = r.json()
    ids = {e["id"] for e in events}
    assert root_id in ids and child_id in ids

    # lineage: should return child and root (child first because query starts from id)
    r = client.get(f"/lineage/{child_id}")
    assert r.status_code == 200
    lineage = r.json()
    returned_ids = [e["id"] for e in lineage]
    assert child_id in returned_ids
    assert root_id in returned_ids


def test_receipt_validation(client):
    # issuing receipt for non-existent event -> 400
    r = client.post("/events/nonexistent/receipt", json={})
    assert r.status_code == 400

    # create an event then issue receipt
    r = client.post("/events", json={"name": "EvtForReceipt"})
    assert r.status_code == 200
    evt = r.json()
    evt_id = evt["id"]

    r = client.post(f"/events/{evt_id}/receipt", json={})
    assert r.status_code == 200
    receipt = r.json()
    assert receipt["eventId"] == evt_id


def test_file_save_and_open_creates_events(client, db_session):
    path = "notes/t1.txt"
    save_resp = client.post("/file/save", json={"path": path, "content": "hello world"})
    assert save_resp.status_code == 200
    save_body = save_resp.json()
    assert save_body["status"] == "saved"
    saved_event_id = save_body["eventId"]

    # file should exist in workspace
    resolved_path = Path(main.BASE_WORKSPACE) / Path(path)
    assert resolved_path.exists()
    assert resolved_path.read_text(encoding="utf-8") == "hello world"

    # open file
    open_resp = client.post("/file/open", json={"path": path})
    assert open_resp.status_code == 200
    open_body = open_resp.json()
    assert open_body["content"] == "hello world"

    # ensure the saved_event_id is present in events
    events_resp = client.get("/events")
    assert events_resp.status_code == 200
    events = events_resp.json()
    ids = {e["id"] for e in events}
    assert saved_event_id in ids

    # Every API-created event, including file operations, must have a signed
    # ledger record and pass exhaustive event-binding verification.
    from sqlalchemy import select, func
    from backend.models import Event, LedgerRecord
    from backend.ledger.verify import verify_ledger
    from backend.config import settings
    assert db_session.scalar(select(func.count()).select_from(Event)) == db_session.scalar(select(func.count()).select_from(LedgerRecord))
    assert verify_ledger(db_session, settings.trusted_signer_public_keys)["valid"] is True
