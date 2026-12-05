import uuid
import time
import os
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
from backend.ledger.append import append_event_with_ledger
from backend.ledger.crypto import LocalSigner
from backend.ledger.trust import require_active_signer
from backend.workspace_fs import open_parent, read_regular, atomic_replace, remove_file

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


class GovernanceRootRotationRequest(BaseModel):
    rotation_id: str = Field(..., min_length=8, max_length=200)
    prior_public_key: str = Field(..., min_length=64, max_length=64)
    new_public_key: str = Field(..., min_length=64, max_length=64)
    reason: str = Field(..., min_length=8, max_length=2000)
    change_reference: str = Field(..., min_length=1, max_length=200)
    issued_at: int
    expires_at: int
    signature: str = Field(..., min_length=128, max_length=128)
    recovery_signatures: dict[str, str] = Field(...)


class GovernanceRootRecoveryRequest(BaseModel):
    recovery_id: str = Field(..., min_length=8, max_length=200)
    prior_public_key: str = Field(..., min_length=64, max_length=64)
    new_public_key: str = Field(..., min_length=64, max_length=64)
    reason: str = Field(..., min_length=8, max_length=2000)
    change_reference: str = Field(..., min_length=1, max_length=200)
    compromise_statement: str = Field(..., min_length=20, max_length=4000)
    issued_at: int
    expires_at: int
    recovery_signatures: dict[str, str] = Field(...)


class GovernanceEvidenceAttestationRequest(BaseModel):
    attestation_id: str = Field(..., min_length=8, max_length=200)
    attestation_type: str = Field(..., regex="^(custody-ceremony|custodian-independence|recovery-approval|deployment-verification)$")
    subject: str = Field(..., min_length=3, max_length=300)
    evidence_reference: str = Field(..., min_length=3, max_length=500)
    evidence_sha256: str = Field(..., regex="^[0-9a-fA-F]{64}$")
    assertion: str = Field(..., min_length=20, max_length=4000)
    verification_method: str = Field(..., min_length=3, max_length=1000)
    observed_at: int
    issued_at: int
    expires_at: int
    deployment_commit: str | None = Field(default=None, max_length=64)
    configuration_sha256: str | None = Field(default=None, regex="^[0-9a-fA-F]{64}$")
    recovery_signatures: dict[str, str] = Field(...)


class SignerTrustChangeRequest(BaseModel):
    authorization_id: str = Field(..., min_length=8, max_length=200)
    signer_id: str = Field(..., min_length=1, max_length=200)
    public_key: str = Field(..., min_length=64, max_length=64)
    prior_status: str = Field(..., min_length=1, max_length=20)
    new_status: str = Field(..., min_length=1, max_length=20)
    reason: str = Field(..., min_length=8, max_length=2000)
    change_reference: str = Field(..., min_length=1, max_length=200)
    issued_at: int
    expires_at: int
    signature: str = Field(..., min_length=128, max_length=128)


def append_api_event(db: Session, event_id: str, name: str, timestamp: int, payload: dict, parent_id: str | None = None, metadata: dict | None = None, commit: bool = True):
    """Append API-originated events through the same trusted signed ledger path."""
    if not settings.ledger_signer_key:
        raise RuntimeError("LEDGER_SIGNER_KEY must be configured to authorize events")
    signer = LocalSigner(settings.ledger_signer_key)
    signer_id = settings.ledger_signer_id or "local-dev"
    require_active_signer(signer_id, settings.signer_policies)
    trusted_key = settings.trusted_signer_public_keys.get(signer_id)
    if not trusted_key or trusted_key.lower() != signer.public_key_hex().lower():
        raise RuntimeError("active signing key is not present in the trusted signer registry")
    return append_event_with_ledger(db, {
        "id": event_id, "name": name, "timestamp": timestamp,
        "parentId": parent_id, "payload": payload, "metadata": metadata or {},
    }, signer, signer_id=signer_id, commit=commit)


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

    try:
        append_api_event(db, event_id, name, timestamp,
                         {"name": name, "parentId": parentId}, parent_id=parentId,
                         metadata={"source": "api.events.create"})
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc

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
        parent_fd, name, rel_path = open_parent(BASE_WORKSPACE, body.path, create=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="workspace path does not exist")
    except OSError as exc:
        raise HTTPException(status_code=400, detail="workspace path contains an unsafe or inaccessible directory") from exc
    try:
        try:
            raw = read_regular(parent_fd, name, MAX_FILE_SIZE)
        except OverflowError as exc:
            raise HTTPException(status_code=413, detail="file exceeds the 1 MB limit") from exc
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=400, detail="path must identify a regular UTF-8 file") from exc
        try:
            content = raw.decode("utf-8") if raw is not None else ""
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="file is not valid UTF-8 text") from exc
    finally:
        os.close(parent_fd)
    timestamp = int(time.time())
    event_id = str(uuid.uuid4())
    file_event_id = str(uuid.uuid4())
    fe = FileEvent(id=file_event_id, eventId=event_id, path=rel_path, timestamp=timestamp)
    try:
        append_api_event(db, event_id, "File.Opened", timestamp, {"path": rel_path, "file_event_id": file_event_id},
                         metadata={"source": "api.file.open"}, commit=False)
        db.add(fe)
        db.commit()
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception:
        db.rollback()
        raise
    return FileOpenResponse(eventId=event_id, path=rel_path, content=content)


@app.post("/file/save", response_model=FileSaveResponse)
def save_file(body: FileSaveRequest, db: Session = Depends(get_db), _auth: None = Depends(require_scope("files:write"))):
    try:
        validate_text_path(body.path)
        content_bytes = body.content.encode("utf-8")
        if len(content_bytes) > MAX_FILE_SIZE:
            raise HTTPException(status_code=413, detail="file content too large")
        parent_fd, name, rel_path = open_parent(BASE_WORKSPACE, body.path, create=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="secure filesystem operations are unavailable") from exc
    except OSError as exc:
        raise HTTPException(status_code=400, detail="workspace path contains an unsafe or inaccessible directory") from exc
    try:
        try:
            previous_bytes = read_regular(parent_fd, name, MAX_FILE_SIZE)
        except OverflowError as exc:
            raise HTTPException(status_code=413, detail="existing file exceeds the 1 MB limit") from exc
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=400, detail="target must be a regular file, not a symlink") from exc
        atomic_replace(parent_fd, name, content_bytes)
        try:
            timestamp = int(time.time())
            last = db.execute(select(FileEvent).where(FileEvent.path == rel_path).order_by(FileEvent.timestamp.desc()).limit(1)).scalars().first()
            parent_id = last.eventId if last else None
            event_id = str(uuid.uuid4())
            file_event_id = str(uuid.uuid4())
            fe = FileEvent(id=file_event_id, eventId=event_id, path=rel_path, timestamp=timestamp)
            append_api_event(db, event_id, "File.Saved", timestamp, {"path": rel_path, "file_event_id": file_event_id},
                             parent_id=parent_id, metadata={"source": "api.file.save"}, commit=False)
            db.add(fe)
            db.commit()
        except Exception as exc:
            db.rollback()
            try:
                if previous_bytes is None:
                    remove_file(parent_fd, name)
                else:
                    atomic_replace(parent_fd, name, previous_bytes)
            except Exception as compensation_exc:
                # The database transaction did not commit and the prior
                # filesystem state could not be restored. Do not imply that
                # rollback succeeded; surface an explicit reconciliation state.
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "database commit failed and filesystem compensation failed; "
                        f"manual reconciliation required for workspace path '{rel_path}'"
                    ),
                ) from compensation_exc
            if isinstance(exc, RuntimeError):
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            raise
    finally:
        os.close(parent_fd)
    return FileSaveResponse(eventId=event_id, path=rel_path, status="saved", parentId=parent_id)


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
    return verify_ledger(db, settings.trusted_signer_public_keys, settings.signer_policies)


@app.post("/signers/{signer_id}/trust-changes")
def record_signer_trust_change(
    signer_id: str,
    body: SignerTrustChangeRequest,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    _auth: None = Depends(require_scope("signers:admin")),
):
    """Apply no policy: record an externally deployed change with root-signed authorization."""
    from backend.ledger.trust import VALID_SIGNER_STATUSES, verify_governance_authorization
    from backend.ledger.crypto import sha256_hex
    now = int(time.time())
    if body.signer_id != signer_id:
        raise HTTPException(status_code=422, detail="path signer ID and signed authorization signer ID differ")
    if body.new_status not in VALID_SIGNER_STATUSES or body.prior_status not in (VALID_SIGNER_STATUSES | {"absent"}):
        raise HTTPException(status_code=422, detail="unsupported signer lifecycle status")
    enrollment_authorization = body.prior_status == "absent"
    if enrollment_authorization:
        if body.new_status != "active" or signer_id in settings.trusted_signer_public_keys:
            raise HTTPException(status_code=409, detail="new enrollment authorization requires an absent signer ID and active target status")
    else:
        allowed_transitions = {"active": {"retired", "revoked"}, "retired": {"revoked"}, "revoked": set()}
        if body.new_status not in allowed_transitions[body.prior_status]:
            raise HTTPException(status_code=422, detail="signer lifecycle transition is not permitted")
        if signer_id not in settings.trusted_signer_public_keys:
            raise HTTPException(status_code=404, detail="signer is not present in trusted public-key registry")
        if settings.trusted_signer_public_keys[signer_id].lower() != body.public_key.lower():
            raise HTTPException(status_code=409, detail="authorized public key does not match deployed signer registry")
    if not enrollment_authorization and settings.signer_policies.get(signer_id) != body.new_status:
        raise HTTPException(status_code=409, detail="deployed SIGNER_POLICIES does not match the authorized new status")
    if body.expires_at <= body.issued_at or body.expires_at - body.issued_at > 86400 or body.issued_at > now + 300 or body.expires_at < now:
        raise HTTPException(status_code=422, detail="governance authorization is expired or outside the permitted 24-hour validity window")
    if not settings.governance_authority_public_key or not verify_governance_authorization(
        settings.governance_authority_public_key, body.dict()
    ):
        raise HTTPException(status_code=403, detail="independent governance authority signature is invalid")
    from backend.ledger.append import lock_ledger_append
    lock_ledger_append(db)
    prior = db.execute(select(Event).where(
        Event.name == "Signer.TrustPolicyChanged",
        Event.payload["authorization_id"].as_string() == body.authorization_id,
    )).scalar_one_or_none()
    if prior:
        raise HTTPException(status_code=409, detail="governance authorization has already been consumed")
    token = (authorization or "")[7:] if (authorization or "").startswith("Bearer ") else ""
    actor_id = settings.api_token_principals.get(token)
    if not actor_id:
        raise HTTPException(status_code=403, detail="administrative token has no attributable principal identity")
    payload = {
        "authorization_id": body.authorization_id, "signer_id": signer_id,
        "public_key_fingerprint_sha256": sha256_hex(bytes.fromhex(body.public_key)),
        "prior_status": body.prior_status, "new_status": body.new_status,
        "reason": body.reason, "change_reference": body.change_reference,
        "issued_at": body.issued_at, "expires_at": body.expires_at,
        "governance_authority_public_key_fingerprint_sha256": sha256_hex(bytes.fromhex(settings.governance_authority_public_key)),
        "governance_signature": body.signature, "actor_id": actor_id,
    }
    event_id = str(uuid.uuid4())
    try:
        event_name = "Signer.TrustEnrollmentAuthorized" if enrollment_authorization else "Signer.TrustPolicyChanged"
        payload["authorization_stage"] = "pre-deployment" if enrollment_authorization else "post-deployment-attestation"
        append_api_event(db, event_id, event_name, now, payload,
                         metadata={"source": "api.signer-trust-change", "evidence_type": payload["authorization_stage"]})
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"event_id": event_id, "status": "recorded", "signer_id": signer_id, "actor_id": actor_id, "evidence": payload}


@app.get("/signers/trust-changes")
def list_signer_trust_changes(db: Session = Depends(get_db), _auth: None = Depends(require_scope("ledger:verify"))):
    rows = db.execute(
        select(Event).where(Event.name.in_(["Signer.TrustPolicyChanged", "Signer.TrustEnrollmentAuthorized"])).order_by(Event.seq.asc())
    ).scalars().all()
    return [{"event_id": row.id, "event_seq": row.seq, "timestamp": row.timestamp, "payload": row.payload}
            for row in rows]


@app.post("/governance/root-rotations")
def record_governance_root_rotation(
    body: GovernanceRootRotationRequest,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    _auth: None = Depends(require_scope("signers:admin")),
):
    """Record a current-root-authorized successor; deploy the successor separately."""
    from backend.ledger.crypto import sha256_hex
    from backend.ledger.trust import verify_governance_authorization, verify_governance_root_rotation_chain, verify_governance_recovery_quorum
    now = int(time.time())
    bootstrap = settings.governance_bootstrap_public_key
    current = settings.governance_authority_public_key
    if not bootstrap or not current:
        raise HTTPException(status_code=503, detail="governance bootstrap/current root is not configured")
    rotations = db.execute(select(Event).where(Event.name.in_(["Governance.RootRotated", "Governance.RootRecovered"])).order_by(Event.seq.asc())).scalars().all()
    valid_chain, chain_error = verify_governance_root_rotation_chain(rotations, bootstrap, current,
        settings.governance_recovery_public_keys, settings.governance_recovery_threshold)
    if not valid_chain:
        raise HTTPException(status_code=503, detail=chain_error)
    if rotations and (rotations[-1].payload or {}).get("activation_stage") == "authorized-not-deployed" and (rotations[-1].payload or {}).get("new_public_key") != current:
        raise HTTPException(status_code=409, detail="previous governance successor is authorized but not deployed")
    if body.prior_public_key != current:
        raise HTTPException(status_code=409, detail="rotation prior key does not match reconstructed current governance root")
    if body.new_public_key == current or body.new_public_key == bootstrap:
        raise HTTPException(status_code=422, detail="successor governance root must be a new distinct key")
    try:
        bytes.fromhex(body.new_public_key)
    except ValueError:
        raise HTTPException(status_code=422, detail="successor governance key must be hexadecimal")
    if body.expires_at <= body.issued_at or body.expires_at - body.issued_at > 86400 or body.issued_at > now + 300 or body.expires_at < now:
        raise HTTPException(status_code=422, detail="root rotation authorization is expired or outside the permitted 24-hour validity window")
    if not verify_governance_authorization(current, {key: value for key, value in body.dict().items() if key != "recovery_signatures"}):
        raise HTTPException(status_code=403, detail="current governance root signature is invalid")
    quorum_ok, quorum_error = verify_governance_recovery_quorum(settings.governance_recovery_public_keys,
        settings.governance_recovery_threshold,
        {key: value for key, value in body.dict().items() if key not in {"signature", "recovery_signatures"}},
        body.recovery_signatures)
    if not quorum_ok:
        raise HTTPException(status_code=403, detail=quorum_error)
    from backend.ledger.append import lock_ledger_append
    lock_ledger_append(db)
    if any((event.payload or {}).get("rotation_id") == body.rotation_id for event in rotations):
        raise HTTPException(status_code=409, detail="governance rotation ID has already been consumed")
    token = (authorization or "")[7:] if (authorization or "").startswith("Bearer ") else ""
    actor_id = settings.api_token_principals.get(token)
    if not actor_id:
        raise HTTPException(status_code=403, detail="administrative token has no attributable principal identity")
    payload = {
        "rotation_id": body.rotation_id, "prior_public_key": body.prior_public_key,
        "new_public_key": body.new_public_key, "reason": body.reason,
        "change_reference": body.change_reference, "issued_at": body.issued_at,
        "expires_at": body.expires_at, "governance_signature": body.signature,
        "recovery_signatures": body.recovery_signatures,
        "prior_key_fingerprint_sha256": sha256_hex(bytes.fromhex(body.prior_public_key)),
        "new_key_fingerprint_sha256": sha256_hex(bytes.fromhex(body.new_public_key)),
        "actor_id": actor_id, "activation_stage": "authorized-not-deployed",
    }
    try:
        append_api_event(db, str(uuid.uuid4()), "Governance.RootRotated", now, payload,
                         metadata={"source": "api.governance-root-rotation", "evidence_type": "root-successor-authorization"})
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"status": "successor-authorized-not-deployed", "rotation_id": body.rotation_id,
            "new_key_fingerprint_sha256": payload["new_key_fingerprint_sha256"], "actor_id": actor_id}


@app.post("/governance/root-recoveries")
def record_governance_root_recovery(
    body: GovernanceRootRecoveryRequest,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    _auth: None = Depends(require_scope("signers:admin")),
):
    """Authorize emergency root replacement using the separately configured recovery quorum."""
    from backend.ledger.crypto import sha256_hex
    from backend.ledger.trust import verify_governance_recovery_quorum, verify_governance_root_rotation_chain
    now = int(time.time())
    bootstrap, current = settings.governance_bootstrap_public_key, settings.governance_authority_public_key
    if not bootstrap or not current:
        raise HTTPException(status_code=503, detail="governance bootstrap/current root is not configured")
    rows = db.execute(select(Event).where(Event.name.in_(["Governance.RootRotated", "Governance.RootRecovered"])).order_by(Event.seq.asc())).scalars().all()
    valid, error = verify_governance_root_rotation_chain(rows, bootstrap, current,
        settings.governance_recovery_public_keys, settings.governance_recovery_threshold)
    if not valid:
        raise HTTPException(status_code=503, detail=error)
    if rows and (rows[-1].payload or {}).get("activation_stage") == "authorized-not-deployed" and (rows[-1].payload or {}).get("new_public_key") != current:
        raise HTTPException(status_code=409, detail="previous governance successor is authorized but not deployed")
    if body.prior_public_key != current:
        raise HTTPException(status_code=409, detail="recovery prior key does not match reconstructed current governance root")
    if body.new_public_key in {current, bootstrap}:
        raise HTTPException(status_code=422, detail="recovery successor must be a distinct governance key")
    try:
        bytes.fromhex(body.new_public_key)
    except ValueError:
        raise HTTPException(status_code=422, detail="recovery successor key must be hexadecimal")
    if body.expires_at <= body.issued_at or body.expires_at - body.issued_at > 86400 or body.issued_at > now + 300 or body.expires_at < now:
        raise HTTPException(status_code=422, detail="recovery authorization is expired or outside the permitted 24-hour validity window")
    fields = {key: value for key, value in body.dict().items() if key != "recovery_signatures"}
    quorum_ok, quorum_error = verify_governance_recovery_quorum(settings.governance_recovery_public_keys,
        settings.governance_recovery_threshold, fields, body.recovery_signatures)
    if not quorum_ok:
        raise HTTPException(status_code=403, detail=quorum_error)
    from backend.ledger.append import lock_ledger_append
    lock_ledger_append(db)
    if any((event.payload or {}).get("recovery_id") == body.recovery_id or (event.payload or {}).get("rotation_id") == body.recovery_id for event in rows):
        raise HTTPException(status_code=409, detail="governance recovery ID has already been consumed")
    token = (authorization or "")[7:] if (authorization or "").startswith("Bearer ") else ""
    actor_id = settings.api_token_principals.get(token)
    if not actor_id:
        raise HTTPException(status_code=403, detail="administrative token has no attributable principal identity")
    payload = {**fields, "recovery_signatures": body.recovery_signatures,
        "prior_key_fingerprint_sha256": sha256_hex(bytes.fromhex(body.prior_public_key)),
        "new_key_fingerprint_sha256": sha256_hex(bytes.fromhex(body.new_public_key)),
        "actor_id": actor_id, "activation_stage": "authorized-not-deployed"}
    try:
        append_api_event(db, str(uuid.uuid4()), "Governance.RootRecovered", now, payload,
            metadata={"source": "api.governance-root-recovery", "evidence_type": "recovery-quorum-authorization"})
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"status": "successor-authorized-not-deployed", "recovery_id": body.recovery_id,
        "new_key_fingerprint_sha256": payload["new_key_fingerprint_sha256"], "actor_id": actor_id}


@app.post("/governance/evidence-attestations")
def record_governance_evidence_attestation(
    body: GovernanceEvidenceAttestationRequest,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    _auth: None = Depends(require_scope("signers:admin")),
):
    """Record externally backed governance evidence with a distinct-custodian quorum."""
    from backend.ledger.crypto import canonical_json_bytes, sha256_hex
    from backend.ledger.trust import verify_governance_recovery_quorum
    now = int(time.time())
    if body.expires_at <= body.issued_at or body.expires_at - body.issued_at > 86400 or body.issued_at > now + 300 or body.expires_at < now:
        raise HTTPException(status_code=422, detail="attestation authorization is expired or outside the permitted 24-hour validity window")
    if body.observed_at > now + 300:
        raise HTTPException(status_code=422, detail="evidence observation time cannot be materially in the future")
    if body.deployment_commit and not __import__("re").fullmatch(r"[0-9a-fA-F]{40,64}", body.deployment_commit):
        raise HTTPException(status_code=422, detail="deployment_commit must be a full hexadecimal commit identifier")
    fields = {key: value for key, value in body.dict().items() if key != "recovery_signatures"}
    quorum_ok, quorum_error = verify_governance_recovery_quorum(settings.governance_recovery_public_keys,
        settings.governance_recovery_threshold, fields, body.recovery_signatures)
    if not quorum_ok:
        raise HTTPException(status_code=403, detail=quorum_error)
    from backend.ledger.append import lock_ledger_append
    lock_ledger_append(db)
    existing = db.execute(select(Event).where(Event.name == "Governance.EvidenceAttested")).scalars().all()
    if any((event.payload or {}).get("attestation_id") == body.attestation_id for event in existing):
        raise HTTPException(status_code=409, detail="governance attestation ID has already been consumed")
    token = (authorization or "")[7:] if (authorization or "").startswith("Bearer ") else ""
    actor_id = settings.api_token_principals.get(token)
    if not actor_id:
        raise HTTPException(status_code=403, detail="administrative token has no attributable principal identity")
    payload = {**fields, "recovery_signatures": body.recovery_signatures,
        "evidence_sha256": body.evidence_sha256.lower(),
        "configuration_sha256": body.configuration_sha256.lower() if body.configuration_sha256 else None,
        "recovery_threshold": settings.governance_recovery_threshold,
        "configured_custodian_ids": sorted(settings.governance_recovery_public_keys),
        "submitted_custodian_ids": sorted(body.recovery_signatures),
        "evidence_reference_sha256": sha256_hex(body.evidence_reference.encode("utf-8")),
        "actor_id": actor_id,
        "attestation_semantics": "custodian-quorum-attested; evidence-content-not-independently-fetched-or-verified"}
    try:
        event_id = str(uuid.uuid4())
        append_api_event(db, event_id, "Governance.EvidenceAttested", now, payload,
            metadata={"source": "api.governance-evidence-attestation", "evidence_type": body.attestation_type,
                      "evidence_sha256": body.evidence_sha256.lower()})
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"event_id": event_id, "status": "recorded", "attestation_id": body.attestation_id,
        "attestation_type": body.attestation_type, "evidence_sha256": body.evidence_sha256.lower(),
        "actor_id": actor_id, "custodian_quorum": f"{len(body.recovery_signatures)}/{settings.governance_recovery_threshold}",
        "attestation_semantics": payload["attestation_semantics"]}


@app.get("/governance/evidence-attestations")
def list_governance_evidence_attestations(db: Session = Depends(get_db), _auth: None = Depends(require_scope("ledger:verify"))):
    from backend.ledger.verify import verify_ledger
    rows = db.execute(select(Event).where(Event.name == "Governance.EvidenceAttested").order_by(Event.seq.asc())).scalars().all()
    ledger_result = verify_ledger(db, settings.trusted_signer_public_keys, settings.signer_policies)
    return {"ledger_valid": ledger_result.get("valid", False), "ledger_status": ledger_result,
        "attestations": [{"event_id": row.id, "event_seq": row.seq, "payload": row.payload} for row in rows]}


@app.get("/governance/root-rotations")
def list_governance_root_rotations(db: Session = Depends(get_db), _auth: None = Depends(require_scope("ledger:verify"))):
    rows = db.execute(select(Event).where(Event.name.in_(["Governance.RootRotated", "Governance.RootRecovered"])).order_by(Event.seq.asc())).scalars().all()
    valid, error = __import__("backend.ledger.trust", fromlist=["verify_governance_root_rotation_chain"]).verify_governance_root_rotation_chain(
        rows, settings.governance_bootstrap_public_key, settings.governance_authority_public_key,
        settings.governance_recovery_public_keys, settings.governance_recovery_threshold
    ) if settings.governance_bootstrap_public_key and settings.governance_authority_public_key else (False, "governance root is not configured")
    return {"valid": valid, "reason": error, "current_deployment_key_fingerprint_sha256": __import__("backend.ledger.crypto", fromlist=["sha256_hex"]).sha256_hex(bytes.fromhex(settings.governance_authority_public_key)) if settings.governance_authority_public_key else None, "rotations": [{"event_id": row.id, "event_seq": row.seq, "payload": row.payload} for row in rows]}
