import uuid
import time
import sqlite3
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Workspace (sandbox for file operations) ---
BASE_WORKSPACE = Path(__file__).parent / "workspace"
BASE_WORKSPACE.mkdir(exist_ok=True)


def resolve_workspace_path(rel_path: str) -> Path:
    """Resolve a user-supplied relative path into the workspace.

    Reject absolute paths and any path that attempts to escape the workspace
    using '..'. Returns a Path inside BASE_WORKSPACE.
    """
    p = Path(rel_path)
    if p.is_absolute():
        raise ValueError("absolute paths are not allowed")
    if ".." in p.parts:
        raise ValueError("path traversal not allowed")

    candidate = (BASE_WORKSPACE / p).resolve()
    base_resolved = BASE_WORKSPACE.resolve()
    try:
        candidate.relative_to(base_resolved)
    except Exception:
        raise ValueError("path escapes workspace")
    return candidate


# --- Database ---

conn = sqlite3.connect("events.db", check_same_thread=False)
# We will create cursors per-request instead of sharing a global cursor.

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


# --- Pydantic models ---

class EventResponse(BaseModel):
    id: str
    timestamp: int
    name: str
    parentId: Optional[str] = None


class ReceiptResponse(BaseModel):
    id: str
    eventId: str
    status: str
    details: str


class FileOpenResponse(BaseModel):
    eventId: str
    path: str
    content: str


class FileSaveResponse(BaseModel):
    eventId: str
    path: str
    status: str
    parentId: Optional[str] = None


# --- Helpers ---

def event_exists(cur: sqlite3.Cursor, event_id: str) -> bool:
    row = cur.execute("SELECT 1 FROM events WHERE id = ?", (event_id,)).fetchone()
    return row is not None


# --- Endpoints ---

@app.post("/events", response_model=EventResponse)
def create_event(name: str, parentId: Optional[str] = None):
    # validate parentId if provided
    cur = conn.cursor()
    try:
        if parentId is not None and not event_exists(cur, parentId):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="parentId does not reference an existing event",
            )

        event_id = str(uuid.uuid4())
        timestamp = int(time.time())

        cur.execute(
            """
            INSERT INTO events (id, timestamp, name, parentId)
            VALUES (?, ?, ?, ?)
            """,
            (event_id, timestamp, name, parentId),
        )
        conn.commit()

        return EventResponse(id=event_id, timestamp=timestamp, name=name, parentId=parentId)
    finally:
        cur.close()


@app.get("/events", response_model=list[EventResponse])
def list_events():
    cur = conn.cursor()
    try:
        rows = cur.execute(
            """
            SELECT id, timestamp, name, parentId
            FROM events
            ORDER BY timestamp ASC
            """
        ).fetchall()

        return [EventResponse(id=row[0], timestamp=row[1], name=row[2], parentId=row[3]) for row in rows]
    finally:
        cur.close()


@app.get("/lineage/{event_id}", response_model=list[EventResponse])
def get_lineage(event_id: str):
    cur = conn.cursor()
    try:
        query = """
        WITH RECURSIVE lineage(id, timestamp, name, parentId) AS (
            SELECT id, timestamp, name, parentId
            FROM events
            WHERE id = ?

            UNION ALL

            SELECT e.id, e.timestamp, e.name, e.parentId
            FROM events e
            JOIN lineage l
                ON e.id = l.parentId
        )
        SELECT * FROM lineage;
        """

        rows = cur.execute(query, (event_id,)).fetchall()

        return [EventResponse(id=row[0], timestamp=row[1], name=row[2], parentId=row[3]) for row in rows]
    finally:
        cur.close()


@app.post("/events/{event_id}/receipt", response_model=ReceiptResponse)
def issue_receipt(event_id: str, status: str = "PASS", details: str = "Receipt issued"):
    cur = conn.cursor()
    try:
        if not event_exists(cur, event_id):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="event_id does not exist",
            )

        receipt_id = str(uuid.uuid4())

        cur.execute(
            """
            INSERT INTO receipts (id, eventId, status, details)
            VALUES (?, ?, ?, ?)
            """,
            (receipt_id, event_id, status, details),
        )

        conn.commit()

        return ReceiptResponse(id=receipt_id, eventId=event_id, status=status, details=details)
    finally:
        cur.close()


@app.get("/receipts", response_model=list[ReceiptResponse])
def list_receipts():
    cur = conn.cursor()
    try:
        rows = cur.execute(
            """
            SELECT id, eventId, status, details
            FROM receipts
            """
        ).fetchall()

        return [ReceiptResponse(id=row[0], eventId=row[1], status=row[2], details=row[3]) for row in rows]
    finally:
        cur.close()


@app.post("/file/open", response_model=FileOpenResponse)
def open_file(path: str):
    # restrict path to workspace
    try:
        resolved = resolve_workspace_path(path)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    timestamp = int(time.time())
    event_id = str(uuid.uuid4())

    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO events (id, timestamp, name, parentId)
            VALUES (?, ?, ?, ?)
            """,
            (event_id, timestamp, "File.Opened", None),
        )

        file_event_id = str(uuid.uuid4())

        cur.execute(
            """
            INSERT INTO file_events (id, eventId, path, timestamp)
            VALUES (?, ?, ?, ?)
            """,
            (file_event_id, event_id, str(resolved), timestamp),
        )

        conn.commit()

        if resolved.exists():
            with open(resolved, "r", encoding="utf-8") as f:
                content = f.read()
        else:
            content = ""

        return FileOpenResponse(eventId=event_id, path=str(resolved), content=content)
    finally:
        cur.close()


@app.post("/file/save", response_model=FileSaveResponse)
def save_file(path: str, content: str):
    try:
        resolved = resolve_workspace_path(path)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

    timestamp = int(time.time())

    # write file (ensure parents exist)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    with open(resolved, "w", encoding="utf-8") as f:
        f.write(content)

    cur = conn.cursor()
    try:
        row = cur.execute(
            """
            SELECT eventId
            FROM file_events
            WHERE path = ?
            ORDER BY timestamp DESC
            LIMIT 1
            """,
            (str(resolved),),
        ).fetchone()

        parent_id = None
        if row:
            parent_id = row[0]

        event_id = str(uuid.uuid4())

        cur.execute(
            """
            INSERT INTO events (id, timestamp, name, parentId)
            VALUES (?, ?, ?, ?)
            """,
            (event_id, timestamp, "File.Saved", parent_id),
        )

        file_event_id = str(uuid.uuid4())

        cur.execute(
            """
            INSERT INTO file_events (id, eventId, path, timestamp)
            VALUES (?, ?, ?, ?)
            """,
            (file_event_id, event_id, str(resolved), timestamp),
        )

        conn.commit()

        return FileSaveResponse(eventId=event_id, path=str(resolved), status="saved", parentId=parent_id)
    finally:
        cur.close()
