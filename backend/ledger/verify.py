from sqlalchemy import select, func
from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError
from backend.models import Event, LedgerRecord, LegacyEventBaseline
from backend.ledger.crypto import canonical_json_bytes, sha256_hex, chain_hash, event_binding_hash, signed_ledger_hash
from backend.ledger.trust import signer_status

def verify_ledger(db, trusted_public_keys, signer_policies=None):
    # Exhaustive coverage check: every event must either have a signed ledger
    # record or be explicitly classified as historical, unsigned legacy data.
    missing = db.execute(
        select(Event.seq, Event.id, LegacyEventBaseline.event_seq)
        .outerjoin(LedgerRecord, LedgerRecord.event_seq == Event.seq)
        .outerjoin(LegacyEventBaseline, LegacyEventBaseline.event_seq == Event.seq)
        .where(LedgerRecord.seq.is_(None))
        .order_by(Event.seq.asc())
    ).all()
    unclassified = [(seq, event_id) for seq, event_id, baseline_seq in missing if baseline_seq is None]
    if unclassified:
        return {"valid": False, "verified_records": 0, "failed_record": None,
                "reason": "event missing ledger entry", "unledgered_events": len(missing),
                "unclassified_events": unclassified[:20]}
    if missing:
        return {"valid": False, "verified_records": 0, "failed_record": None,
                "reason": "legacy unsigned events classified outside signed ledger",
                "unledgered_events": len(missing), "legacy_baseline_events": len(missing)}
    rows = db.execute(select(LedgerRecord, Event).join(Event, Event.seq == LedgerRecord.event_seq).order_by(LedgerRecord.seq.asc())).all()
    ledger_total = db.scalar(select(func.count()).select_from(LedgerRecord)) or 0
    if ledger_total != len(rows):
        return {"valid": False, "verified_records": 0, "failed_record": None,
                "reason": "ledger record references a missing event",
                "orphaned_ledger_records": ledger_total - len(rows)}
    previous_hash = None
    legacy_binding_records = 0
    for expected_seq, (record, event) in enumerate(rows, start=1):
        if record.seq != expected_seq:
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "ledger sequence gap"}
        if record.prev_hash != previous_hash:
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "previous hash mismatch"}
        if record.binding_version == 1:
            legacy_binding_records += 1
            computed_payload_hash = sha256_hex(canonical_json_bytes(event.payload))
        elif record.binding_version == 2:
            legacy_binding_records += 1
            computed_payload_hash = event_binding_hash(event)
        elif record.binding_version == 3:
            computed_payload_hash = event_binding_hash(event)
        else:
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "unsupported event binding version"}
        if computed_payload_hash != record.payload_hash:
            return {"valid": False, "verified_records": expected_seq - 1, "failed_record": record.seq, "reason": "event binding hash mismatch"}
        if record.binding_version == 3:
            computed_chain_hash = signed_ledger_hash(previous_hash, computed_payload_hash, event.seq, record.created_at, record.signer_id, record.binding_version)
        else:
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
        try:
            lifecycle = signer_status(record.signer_id, signer_policies)
        except ValueError:
            return {"valid": False, "verified_records": expected_seq, "failed_record": record.seq, "reason": "invalid signer lifecycle policy"}
        if lifecycle == "revoked":
            return {"valid": False, "verified_records": expected_seq, "failed_record": record.seq,
                    "reason": "signer revoked", "cryptographic_signature_valid": True,
                    "trust_adjudication_required": True, "signer_id": record.signer_id}
        previous_hash = record.chain_hash
    if legacy_binding_records:
        return {"valid": False, "verified_records": len(rows), "failed_record": None,
                "reason": "legacy payload-only bindings do not cover complete event content",
                "legacy_binding_records": legacy_binding_records,
                "coverage": "all events are ledgered, but some signatures bind payload only"}
    return {"valid": True, "verified_records": len(rows), "failed_record": None, "reason": None,
            "legacy_baseline_events": 0, "legacy_binding_records": 0,
            "coverage": "all events are signed and fully bound, including signer identity"}
