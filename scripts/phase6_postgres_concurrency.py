"""PostgreSQL concurrency acceptance for idempotency and ledger serialization."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

from sqlalchemy import func, select

from backend.config import settings
from backend.db import SessionLocal
from backend.contracts import Contract
from backend.models import Event, LedgerRecord, IdempotencyRecord
from backend.cse.service import process_transition
from backend.ledger.crypto import LocalSigner
from backend.ledger.verify import verify_ledger

if not settings.database_url.startswith("postgresql"):
    raise SystemExit("FAIL: this acceptance test requires PostgreSQL")

run_id = uuid4().hex
entity_type = f"concurrency-{run_id}"
signer = LocalSigner(settings.ledger_signer_key)
settings.trusted_signer_public_keys = {settings.ledger_signer_id: signer.public_key_hex()}

with SessionLocal() as db:
    db.add(Contract(
        id=f"concurrency-contract-{run_id}", name="Concurrency acceptance",
        entity_type=entity_type, action="create",
        schema={"type": "object", "properties": {"value": {"type": "integer"}},
                "required": ["value"], "additionalProperties": False},
        version=1, active=True,
    ))
    db.commit()


def concurrent_call(request, workers=12):
    barrier = Barrier(workers)
    def invoke(_):
        with SessionLocal() as db:
            barrier.wait(timeout=20)
            return process_transition(db, request)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(invoke, range(workers)))

# Same key + same request: exactly one durable event; every caller resolves
# to that event, and all but one are recognized as replays.
same_request = {"entity_type": entity_type, "action": "create",
                "payload": {"value": 1}, "idempotency_key": f"same-{run_id}"}
same_results = concurrent_call(same_request)
same_ids = {r["event_id"] for r in same_results}
assert len(same_ids) == 1, same_results
assert sum(not r["replayed"] for r in same_results) == 1, same_results
assert sum(r["replayed"] for r in same_results) == 11, same_results

# Same key + different payload: one request wins; all conflicting requests
# must fail closed and must not create additional events.
conflict_key = f"conflict-{run_id}"
conflict_requests = [
    {"entity_type": entity_type, "action": "create", "payload": {"value": n},
     "idempotency_key": conflict_key}
    for n in range(12, 24)
]
barrier = Barrier(len(conflict_requests))
def invoke_conflict(request):
    with SessionLocal() as db:
        barrier.wait(timeout=20)
        try:
            return ("accepted", process_transition(db, request))
        except ValueError as exc:
            return ("rejected", str(exc))
with ThreadPoolExecutor(max_workers=len(conflict_requests)) as pool:
    conflict_results = list(pool.map(invoke_conflict, conflict_requests))
assert sum(kind == "accepted" for kind, _ in conflict_results) == 1, conflict_results
assert sum(kind == "rejected" for kind, _ in conflict_results) == 11, conflict_results

# Distinct concurrent requests: all commits succeed and the ledger remains
# a single contiguous, correctly linked and signed chain.
distinct_requests = [
    {"entity_type": entity_type, "action": "create", "payload": {"value": n},
     "idempotency_key": f"distinct-{run_id}-{n}"}
    for n in range(100, 124)
]
distinct_results = None
barrier = Barrier(len(distinct_requests))
def invoke_distinct(request):
    with SessionLocal() as db:
        barrier.wait(timeout=20)
        return process_transition(db, request)
with ThreadPoolExecutor(max_workers=len(distinct_requests)) as pool:
    distinct_results = list(pool.map(invoke_distinct, distinct_requests))
assert len({r["event_id"] for r in distinct_results}) == 24
assert all(not r["replayed"] for r in distinct_results)

with SessionLocal() as db:
    verify = verify_ledger(db, settings.trusted_signer_public_keys)
    assert verify["valid"], verify
    event_count = db.scalar(select(func.count()).select_from(Event))
    ledger_count = db.scalar(select(func.count()).select_from(LedgerRecord))
    idempotency_count = db.scalar(select(func.count()).select_from(IdempotencyRecord))
    assert event_count == ledger_count == idempotency_count, (event_count, ledger_count, idempotency_count)

print({
    "same_key_same_payload": {"callers": 12, "unique_event_ids": len(same_ids),
                               "created": 1, "replayed": 11, "status": "PASS"},
    "same_key_different_payload": {"callers": 12, "accepted": 1, "rejected": 11,
                                    "status": "PASS"},
    "distinct_concurrent_appends": {"callers": 24, "created": len(distinct_results),
                                     "status": "PASS"},
    "ledger_verification": verify,
    "database_totals": {"events": event_count, "ledger": ledger_count,
                         "idempotency_records": idempotency_count},
    "acceptance": "PASS",
})
