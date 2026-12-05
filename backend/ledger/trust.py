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


def verify_governance_root_rotation_chain(events, bootstrap_public_key_hex, configured_current_public_key_hex):
    """Replay sequential root rotations from an out-of-band bootstrap anchor."""
    current = bootstrap_public_key_hex
    configured_predecessor = bootstrap_public_key_hex
    pending_deployment = False
    seen_ids = set()
    for event in events:
        payload = event.payload or {}
        if event.name != "Governance.RootRotated":
            continue
        rotation_id = payload.get("rotation_id")
        if not rotation_id or rotation_id in seen_ids:
            return False, "duplicate or missing governance rotation ID"
        if payload.get("prior_public_key") != current:
            return False, "governance root rotation chain prior-key mismatch"
        authorization = {
            "rotation_id": rotation_id,
            "prior_public_key": payload.get("prior_public_key"),
            "new_public_key": payload.get("new_public_key"),
            "reason": payload.get("reason"),
            "change_reference": payload.get("change_reference"),
            "issued_at": payload.get("issued_at"),
            "expires_at": payload.get("expires_at"),
        }
        if not verify_governance_authorization(current, {**authorization, "signature": payload.get("governance_signature")}):
            return False, "governance root rotation signature invalid"
        if not isinstance(authorization["new_public_key"], str) or len(authorization["new_public_key"]) != 64:
            return False, "governance root rotation contains invalid next key"
        try:
            bytes.fromhex(authorization["new_public_key"])
        except ValueError:
            return False, "governance root rotation contains invalid next key"
        seen_ids.add(rotation_id)
        configured_predecessor = current
        current = authorization["new_public_key"]
        pending_deployment = payload.get("activation_stage") == "authorized-not-deployed"
    if current != configured_current_public_key_hex:
        if not (pending_deployment and configured_predecessor == configured_current_public_key_hex):
            return False, "configured governance root does not match reconstructed rotation chain"
    return True, ("successor authorized; deployment pending" if pending_deployment and configured_current_public_key_hex == configured_predecessor else None)
