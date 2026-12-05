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


def verify_governance_recovery_quorum(public_keys, threshold, signed_fields, signatures):
    """Verify distinct configured recovery custodians over one canonical authorization."""
    if not isinstance(public_keys, dict) or not isinstance(threshold, int) or threshold < 2 or threshold > len(public_keys):
        return False, "governance recovery quorum is not safely configured"
    configured_values = [value.lower() for value in public_keys.values() if isinstance(value, str)]
    if len(configured_values) != len(public_keys) or len(set(configured_values)) != len(public_keys):
        return False, "governance recovery custodians must have distinct public keys"
    if not isinstance(signatures, dict):
        return False, "governance recovery signatures are missing"
    valid = set()
    for custodian_id, signature_hex in signatures.items():
        public_hex = public_keys.get(custodian_id)
        if not isinstance(public_hex, str) or len(public_hex) != 64 or not isinstance(signature_hex, str):
            continue
        try:
            VerifyKey(bytes.fromhex(public_hex)).verify(canonical_json_bytes(signed_fields), bytes.fromhex(signature_hex))
            valid.add(custodian_id)
        except (BadSignatureError, ValueError, TypeError):
            continue
    if len(valid) < threshold:
        return False, f"governance recovery quorum not met ({len(valid)}/{threshold})"
    return True, None


def verify_governance_root_rotation_chain(events, bootstrap_public_key_hex, configured_current_public_key_hex,
                                          recovery_public_keys=None, recovery_threshold=0):
    """Replay sequential root rotations from an out-of-band bootstrap anchor."""
    current = bootstrap_public_key_hex
    configured_predecessor = bootstrap_public_key_hex
    pending_deployment = False
    seen_ids = set()
    for event in events:
        payload = event.payload or {}
        if event.name not in {"Governance.RootRotated", "Governance.RootRecovered"}:
            continue
        rotation_id = payload.get("rotation_id") or payload.get("recovery_id")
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
        if event.name == "Governance.RootRotated":
            if not verify_governance_authorization(current, {**authorization, "signature": payload.get("governance_signature")}):
                return False, "governance root rotation signature invalid"
            # Historical Closure 008 rotations predate quorum policy. Their signed ledger
            # payload remains verifiable; all new endpoint-created rotations carry quorum signatures.
            if "recovery_signatures" in payload:
                quorum_ok, quorum_error = verify_governance_recovery_quorum(
                    recovery_public_keys or {}, recovery_threshold, authorization, payload.get("recovery_signatures"))
                if not quorum_ok:
                    return False, quorum_error
        else:
            recovery_fields = {key: payload.get(key) for key in (
                "recovery_id", "prior_public_key", "new_public_key", "reason", "change_reference",
                "issued_at", "expires_at", "compromise_statement")}
            quorum_ok, quorum_error = verify_governance_recovery_quorum(
                recovery_public_keys or {}, recovery_threshold, recovery_fields, payload.get("recovery_signatures"))
            if not quorum_ok:
                return False, quorum_error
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
