import hashlib
import json
from datetime import datetime, timezone
from nacl.signing import SigningKey

def canonical_json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")

def sha256_hex(value: bytes) -> str:
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError("sha256_hex expects bytes")
    return hashlib.sha256(value).hexdigest()

def _timestamp_text(value):
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat()
        except ValueError:
            return value
    return str(value)

def event_binding_hash(event):
    """Hash every security-relevant event field using canonical JSON."""
    bound = {
        "id": str(event.id),
        "timestamp": int(event.timestamp),
        "name": str(event.name),
        "parentId": event.parentId,
        "payload": event.payload,
        "metadata": event.event_metadata or {},
    }
    return sha256_hex(canonical_json_bytes(bound))

def chain_hash(prev_hash, payload_hash, event_seq, created_at):
    """Legacy v1/v2 chain digest; retained for historical verification."""
    body = {"prev_hash": prev_hash, "payload_hash": payload_hash, "event_seq": int(event_seq), "created_at": _timestamp_text(created_at)}
    return sha256_hex(canonical_json_bytes(body))

def signed_ledger_hash(prev_hash, event_binding, event_seq, created_at, signer_id, binding_version):
    """Version-3 digest binds event content and the asserted signer identity."""
    if not isinstance(signer_id, str) or not signer_id.strip():
        raise ValueError("signer_id must be a non-empty string")
    body = {
        "prev_hash": prev_hash,
        "event_binding": event_binding,
        "event_seq": int(event_seq),
        "created_at": _timestamp_text(created_at),
        "signer_id": signer_id,
        "binding_version": int(binding_version),
    }
    return sha256_hex(canonical_json_bytes(body))

class LocalSigner:
    def __init__(self, signing_key_hex: str):
        try:
            self._key = SigningKey(bytes.fromhex(signing_key_hex))
        except Exception as exc:
            raise ValueError("signing key must be a valid 32-byte Ed25519 private key encoded as hex") from exc
    def sign(self, data_hex: str) -> bytes:
        return self._key.sign(bytes.fromhex(data_hex)).signature
    def public_key_hex(self) -> str:
        return self._key.verify_key.encode().hex()
