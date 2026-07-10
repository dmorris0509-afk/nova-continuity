from typing import Any
from pydantic import BaseModel


class TransitionRequest(BaseModel):
    request_id: str | None = None
    idempotency_key: str | None = None
    entity_type: str
    action: str
    payload: dict
    metadata: dict | None = None


class TransitionResponse(BaseModel):
    event_seq: int
    event_id: str
    message: str
