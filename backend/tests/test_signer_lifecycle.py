import pytest
from nacl.signing import SigningKey

from backend.ledger.append import append_event_with_ledger
from backend.ledger.crypto import LocalSigner
from backend.ledger.trust import require_active_signer
from backend.ledger.verify import verify_ledger


def _append(db, key_hex, signer_id):
    append_event_with_ledger(
        db,
        {"id": f"event-{signer_id}", "name": "Lifecycle.Test", "timestamp": 123, "payload": {"signer": signer_id}},
        LocalSigner(key_hex),
        signer_id=signer_id,
    )


def test_rotation_preserves_retired_signer_historical_verification(db_session):
    old_key = SigningKey.generate().encode().hex()
    new_key = SigningKey.generate().encode().hex()
    old_signer = LocalSigner(old_key)
    new_signer = LocalSigner(new_key)
    _append(db_session, old_key, "signer-old")

    # Enroll the replacement key before switching the active signer.
    trusted = {
        "signer-old": old_signer.public_key_hex(),
        "signer-new": new_signer.public_key_hex(),
    }
    policies = {"signer-old": "retired", "signer-new": "active"}
    assert verify_ledger(db_session, trusted, policies)["valid"] is True
    assert require_active_signer("signer-new", policies) is True
    with pytest.raises(RuntimeError, match="retired"):
        require_active_signer("signer-old", policies)

    _append(db_session, new_key, "signer-new")
    result = verify_ledger(db_session, trusted, policies)
    assert result["valid"] is True
    assert result["verified_records"] == 2


def test_revoked_signer_preserves_crypto_evidence_but_fails_trust(db_session):
    key = SigningKey.generate().encode().hex()
    signer = LocalSigner(key)
    _append(db_session, key, "compromised-signer")
    result = verify_ledger(
        db_session,
        {"compromised-signer": signer.public_key_hex()},
        {"compromised-signer": "revoked"},
    )
    assert result["valid"] is False
    assert result["reason"] == "signer revoked"
    assert result["cryptographic_signature_valid"] is True
    assert result["trust_adjudication_required"] is True
    with pytest.raises(RuntimeError, match="revoked"):
        require_active_signer("compromised-signer", {"compromised-signer": "revoked"})


def test_unknown_signer_lifecycle_status_is_not_accepted(db_session):
    key = SigningKey.generate().encode().hex()
    signer = LocalSigner(key)
    _append(db_session, key, "signer-unknown-policy")
    result = verify_ledger(
        db_session,
        {"signer-unknown-policy": signer.public_key_hex()},
        {"signer-unknown-policy": "paused"},
    )
    assert result["valid"] is False
    assert result["reason"] == "invalid signer lifecycle policy"
