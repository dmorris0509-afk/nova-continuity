from sqlalchemy import select
from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError
from backend.models import Event, LedgerRecord
from backend.ledger.crypto import canonical_json_bytes, sha256_hex, chain_hash

def verify_ledger(db, trusted_public_keys):
    rows = db.execute(select(LedgerRecord, Event).join(Event, Event.seq == LedgerRecord.event_seq).order_by(LedgerRecord.seq.asc())).all()
    previous_hash = None
    for expected_seq, (record, event) in enumerate(rows, start=1):
        if record.seq != expected_seq:
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "ledger sequence gap"}
        if record.prev_hash != previous_hash:
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "previous hash mismatch"}
        computed_payload_hash = sha256_hex(canonical_json_bytes(event.payload))
        if computed_payload_hash != record.payload_hash:
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "payload hash mismatch"}
        computed_chain_hash = chain_hash(previous_hash, computed_payload_hash, event.seq, record.created_at)
        if computed_chain_hash != record.chain_hash:
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "chain hash mismatch"}
        public_key_hex = trusted_public_keys.get(record.signer_id)
        if not public_key_hex:
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "untrusted signer"}
        try:
            verify_key = VerifyKey(bytes.fromhex(public_key_hex))
            verify_key.verify(bytes.fromhex(record.chain_hash), record.signature)
        except (BadSignatureError, ValueError, TypeError):
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "signature invalid"}
        previous_hash = record.chain_hash
    return {"valid": True, "verified_records": len(rows), "failed_record": None, "reason": None}
