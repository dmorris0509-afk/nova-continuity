"""Signer lifecycle policy and independent governance authorization."""

from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError

from backend.ledger.crypto import canonical_json_bytes

VALID_SIGNER_STATUSES = {"active", "retired", "revoked"}


def signer_status(signer_id, policies=None):
    policies = policies or {}
    status = policies.get(signer_id, "active")
    if status not in VALID_SIGNER_STATUSES:
        raise ValueError(f"unsupported lifecycle status for signer {signer_id!r}")
    return status


def require_active_signer(signer_id, policies=None):
    status = signer_status(signer_id, policies)
    if status != "active":
        raise RuntimeError(f"signer {signer_id!r} is {status}; only active signers may create new records")
    return True


def verify_governance_authorization(public_key_hex, authorization):
    """Verify root-key signature over every authorization field except signature."""
    if not isinstance(public_key_hex, str) or len(public_key_hex) != 64:
        return False
    signature_hex = authorization.get("signature")
    if not isinstance(signature_hex, str):
        return False
    signed_fields = {key: value for key, value in authorization.items() if key != "signature"}
    try:
        VerifyKey(bytes.fromhex(public_key_hex)).verify(
            canonical_json_bytes(signed_fields), bytes.fromhex(signature_hex)
        )
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False
