import uuid
import time
import os
import tempfile
import hmac
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, status, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import select, text

from backend.db import get_db
from backend.models import Event, Receipt, FileEvent
from backend.cse.schemas import TransitionRequest
from backend.cse.service import process_transition
from backend.config import settings
from backend.ledger.verify import verify_ledger

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
)

# --- Workspace (sandbox for file operations) ---
BASE_WORKSPACE = Path(__file__).parent / "workspace"
BASE_WORKSPACE.mkdir(exist_ok=True)

# file handling policy
MAX_FILE_SIZE = 1_000_000  # bytes (1 MB)
ALLOWED_TEXT_EXTENSIONS = {
    ".txt",
    ".md",
    ".py",
    ".json",
    ".csv",
    ".yaml",
    ".yml",
    ".html",
    ".js",
    ".ts",
    ".css",
}


def require_scope(required_scope: str):
    def dependency(authorization: str | None = Header(default=None)):
        supplied = authorization or ""
        if not supplied.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="valid bearer token required", headers={"WWW-Authenticate": "Bearer"})
        token = supplied[7:]
        configured = settings.api_tokens.get(token)
        if configured is None and settings.api_auth_token and hmac.compare_digest(token, settings.api_auth_token):
            configured = ["*"]  # compatibility for existing single-token deployments
        if configured is None:
            if settings.env.lower() in {"prod", "production"} and not settings.api_tokens and not settings.api_auth_token:
                raise HTTPException(status_code=503, detail="API authentication is not configured")
            raise HTTPException(status_code=401, detail="unknown bearer token", headers={"WWW-Authenticate": "Bearer"})
        if "*" not in configured and required_scope not in configured:
            raise HTTPException(status_code=403, detail=f"token lacks required scope: {required_scope}")
    return dependency


def validate_text_path(path: str) -> None:
    suffix = Path(path).suffix.lower()
    if suffix not in ALLOWED_TEXT_EXTENSIONS:
        raise ValueError("file extension is not allowed")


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

    raw_candidate = BASE_WORKSPACE / p
    cursor = BASE_WORKSPACE
    for part in p.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError("symbolic links are not allowed in workspace paths")
    candidate = raw_candidate.resolve()
    base_resolved = BASE_WORKSPACE.resolve()
    try:
        candidate.relative_to(base_resolved)
    except Exception:
        raise ValueError("path escapes workspace")
    return candidate


# --- Pydantic models ---

class EventCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    parentId: Optional[str] = None


class EventResponse(BaseModel):
    id: str
    timestamp: int
    name: str
    parentId: Optional[str] = None


class ReceiptCreate(BaseModel):
    status: str = "PASS"
    details: str = "Receipt issued"


class ReceiptResponse(BaseModel):
    id: str
    eventId: str
    status: str
    details: str


class FileOpenRequest(BaseModel):
    path: str = Field(..., min_length=1)


class FileOpenResponse(BaseModel):
    eventId: str
    path: str
    content: str


class FileSaveRequest(BaseModel):
    path: str = Field(..., min_length=1)
    content: str = Field(..., max_length=MAX_FILE_SIZE)


class FileSaveResponse(BaseModel):
    eventId: str
    path: str
    status: str
    parentId: Optional[str] = None


# --- Helpers ---

def event_exists_db(db: Session, event_id: str) -> bool:
    row = db.execute(select(Event).filter_by(id=event_id)).scalar_one_or_none()
    return row is not None


# --- Endpoints ---



@app.get("/health")
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc
    return {"status": "ok"}


@app.post("/events", response_model=EventResponse)
def create_event(body: EventCreate, db: Session = Depends(get_db), _auth: None = Depends(require_scope("events:write"))):
    name = body.name
    parentId = body.parentId

    # validate parentId if provided
    if parentId is not None and not event_exists_db(db, parentId):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="parentId does not reference an existing event",
        )

    event_id = str(uuid.uuid4())
    timestamp = int(time.time())

    ev = Event(id=event_id, timestamp=timestamp, name=name, parentId=parentId)
    db.add(ev)
    db.commit()
    # refresh to ensure we have any defaults
    db.refresh(ev)

    return EventResponse(id=event_id, timestamp=timestamp, name=name, parentId=parentId)


@app.get("/events", response_model=list[EventResponse])
def list_events(db: Session = Depends(get_db), _auth: None = Depends(require_scope("events:read"))):
    rows = db.execute(select(Event).order_by(Event.timestamp.asc())).scalars().all()
    return [EventResponse(id=r.id, timestamp=r.timestamp, name=r.name, parentId=r.parentId) for r in rows]


@app.get("/lineage/{event_id}", response_model=list[EventResponse])
def get_lineage(event_id: str, db: Session = Depends(get_db), _auth: None = Depends(require_scope("events:read"))):
    # Use a recursive CTE via raw SQL for portability
    query = text(
        """
        WITH RECURSIVE lineage(id, timestamp, name, parentId) AS (
            SELECT id, timestamp, name, parentId
            FROM events
            WHERE id = :event_id

            UNION ALL

            SELECT e.id, e.timestamp, e.name, e.parentId
            FROM events e
            JOIN lineage l
                ON e.id = l.parentId
        )
        SELECT * FROM lineage;
        """
    )

    result = db.execute(query, {"event_id": event_id}).fetchall()
    return [EventResponse(id=row[0], timestamp=row[1], name=row[2], parentId=row[3]) for row in result]


@app.post("/events/{event_id}/receipt", response_model=ReceiptResponse)
def issue_receipt(event_id: str, body: ReceiptCreate = ReceiptCreate(), db: Session = Depends(get_db), _auth: None = Depends(require_scope("receipts:write"))):
    status_val = body.status
    details = body.details

    if not event_exists_db(db, event_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="event_id does not exist",
        )

    receipt_id = str(uuid.uuid4())
    r = Receipt(id=receipt_id, eventId=event_id, status=status_val, details=details)
    db.add(r)
    db.commit()
    db.refresh(r)

    return ReceiptResponse(id=receipt_id, eventId=event_id, status=status_val, details=details)


@app.get("/receipts", response_model=list[ReceiptResponse])
def list_receipts(db: Session = Depends(get_db), _auth: None = Depends(require_scope("receipts:read"))):
    rows = db.execute(select(Receipt)).scalars().all()
    return [ReceiptResponse(id=r.id, eventId=r.eventId, status=r.status, details=r.details) for r in rows]


@app.post("/file/open", response_model=FileOpenResponse)
def open_file(body: FileOpenRequest, db: Session = Depends(get_db), _auth: None = Depends(require_scope("files:read"))):
    try:
        validate_text_path(body.path)
        resolved = resolve_workspace_path(body.path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    content = ""
    if resolved.exists():
        try:
            if not resolved.is_file() or resolved.is_symlink():
                raise HTTPException(status_code=400, detail="path must identify a regular file")
            if resolved.stat().st_size > MAX_FILE_SIZE:
                raise HTTPException(status_code=413, detail="file exceeds the 1 MB limit")
            with resolved.open("r", encoding="utf-8") as handle:
                content = handle.read(MAX_FILE_SIZE + 1)
            if len(content.encode("utf-8")) > MAX_FILE_SIZE:
                raise HTTPException(status_code=413, detail="file exceeds the 1 MB limit")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="file is not valid UTF-8 text") from exc
    timestamp = int(time.time())
    event_id = str(uuid.uuid4())
    rel_path = Path(body.path).as_posix()
    ev = Event(id=event_id, timestamp=timestamp, name="File.Opened", parentId=None)
    fe = FileEvent(id=str(uuid.uuid4()), eventId=event_id, path=rel_path, timestamp=timestamp)
    try:
        db.add_all([ev, fe])
        db.commit()
    except Exception:
        db.rollback()
        raise
    return FileOpenResponse(eventId=event_id, path=rel_path, content=content)


@app.post("/file/save", response_model=FileSaveResponse)
def save_file(body: FileSaveRequest, db: Session = Depends(get_db), _auth: None = Depends(require_scope("files:write"))):
    try:
        validate_text_path(body.path)
        resolved = resolve_workspace_path(body.path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    content_bytes = body.content.encode("utf-8")
    if len(content_bytes) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="file content too large")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    # Re-resolve after directory creation; reject symlink targets and non-regular existing files.
    try:
        resolved = resolve_workspace_path(body.path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if resolved.exists() and (resolved.is_symlink() or not resolved.is_file()):
        raise HTTPException(status_code=400, detail="target must be a regular file, not a symlink")
    previous_bytes = resolved.read_bytes() if resolved.exists() else None
    fd, temp_name = tempfile.mkstemp(prefix=".nova-", dir=str(resolved.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, resolved)
        timestamp = int(time.time())
        last = db.execute(select(FileEvent).where(FileEvent.path == Path(body.path).as_posix()).order_by(FileEvent.timestamp.desc()).limit(1)).scalars().first()
        parent_id = last.eventId if last else None
        event_id = str(uuid.uuid4())
        ev = Event(id=event_id, timestamp=timestamp, name="File.Saved", parentId=parent_id)
        fe = FileEvent(id=str(uuid.uuid4()), eventId=event_id, path=Path(body.path).as_posix(), timestamp=timestamp)
        db.add_all([ev, fe])
        db.commit()
    except Exception:
        db.rollback()
        if previous_bytes is None:
            resolved.unlink(missing_ok=True)
        else:
            restore_fd, restore_name = tempfile.mkstemp(prefix=".nova-restore-", dir=str(resolved.parent))
            with os.fdopen(restore_fd, "wb") as restore:
                restore.write(previous_bytes)
                restore.flush()
                os.fsync(restore.fileno())
            os.replace(restore_name, resolved)
        raise
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
    return FileSaveResponse(eventId=event_id, path=Path(body.path).as_posix(), status="saved", parentId=parent_id)


@app.post("/cse/transition")
def create_transition(body: TransitionRequest, db: Session = Depends(get_db), _auth: None = Depends(require_scope("transitions:write")), idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")):
    try:
        transition = body.dict(exclude_none=True)
        if idempotency_key:
            if transition.get("idempotency_key") and transition["idempotency_key"] != idempotency_key:
                raise ValueError("body and Idempotency-Key header do not match")
            transition["idempotency_key"] = idempotency_key
        return process_transition(db, transition)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/ledger/verify")
def ledger_verify(db: Session = Depends(get_db), _auth: None = Depends(require_scope("ledger:verify"))):
    if not settings.trusted_signer_public_keys:
        raise HTTPException(status_code=503, detail="trusted signer public-key registry is not configured")
    return verify_ledger(db, settings.trusted_signer_public_keys)
