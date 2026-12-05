"""Signer lifecycle policy: active, retired, and revoked identities."""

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
