import time
import pytest
from nacl.signing import SigningKey
from backend.ledger.crypto import canonical_json_bytes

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


def _governance_authorization(root_key, **overrides):
    now = int(time.time())
    body = {
        "authorization_id": "gov-auth-closure007-0001",
        "signer_id": "signer-to-retire",
        "public_key": SigningKey.generate().verify_key.encode().hex(),
        "prior_status": "active", "new_status": "retired",
        "reason": "Scheduled key rotation completed", "change_reference": "CHG-007",
        "issued_at": now - 5, "expires_at": now + 600,
    }
    body.update(overrides)
    body["signature"] = root_key.sign(canonical_json_bytes(body)).signature.hex()
    return body


def test_root_authorized_trust_change_is_attributable_and_verifiable(client, db_session, monkeypatch):
    from backend.config import settings
    from backend.ledger.verify import verify_ledger

    root_key = SigningKey.generate()
    target_key = SigningKey.generate()
    target_id = "signer-to-retire"
    admin_token = "admin-token-for-signer-trust-change"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:authorized-01"})
    monkeypatch.setattr(settings, "governance_authority_public_key", root_key.verify_key.encode().hex())
    monkeypatch.setattr(settings, "trusted_signer_public_keys", {"test-signer": settings.trusted_signer_public_keys["test-signer"], target_id: target_key.verify_key.encode().hex()})
    monkeypatch.setattr(settings, "signer_policies", {"test-signer": "active", target_id: "retired"})
    body = _governance_authorization(root_key, public_key=target_key.verify_key.encode().hex())
    response = client.post(f"/signers/{target_id}/trust-changes", headers={"Authorization": f"Bearer {admin_token}"}, json=body)
    assert response.status_code == 200, response.text
    evidence = response.json()["evidence"]
    assert evidence["actor_id"] == "operator:authorized-01"
    assert evidence["new_status"] == "retired"
    assert evidence["governance_authority_public_key_fingerprint_sha256"]
    assert verify_ledger(db_session, settings.trusted_signer_public_keys, settings.signer_policies)["valid"] is True
    listing = client.get("/signers/trust-changes", headers={"Authorization": "Bearer test-api-token"})
    assert listing.status_code == 200 and len(listing.json()) == 1


def test_operational_signer_cannot_self_authorize_trust_change(client, monkeypatch):
    from backend.config import settings
    target_key = SigningKey.generate()
    root_key = SigningKey.generate()
    admin_token = "admin-token-self-authorization-test"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:authorized-01"})
    monkeypatch.setattr(settings, "governance_authority_public_key", root_key.verify_key.encode().hex())
    monkeypatch.setattr(settings, "trusted_signer_public_keys", {"test-signer": settings.trusted_signer_public_keys["test-signer"], "signer-to-retire": target_key.verify_key.encode().hex()})
    monkeypatch.setattr(settings, "signer_policies", {"test-signer": "active", "signer-to-retire": "retired"})
    # Sign with the operational key, not the independently configured root key.
    operational_key = SigningKey(bytes.fromhex(settings.ledger_signer_key))
    body = _governance_authorization(operational_key, public_key=target_key.verify_key.encode().hex())
    response = client.post("/signers/signer-to-retire/trust-changes", headers={"Authorization": f"Bearer {admin_token}"}, json=body)
    assert response.status_code == 403
    assert "governance authority signature is invalid" in response.text


def test_governance_authorization_cannot_be_replayed(client, db_session, monkeypatch):
    from backend.config import settings
    root_key = SigningKey.generate()
    target_key = SigningKey.generate()
    admin_token = "admin-token-replay-test"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:authorized-01"})
    monkeypatch.setattr(settings, "governance_authority_public_key", root_key.verify_key.encode().hex())
    monkeypatch.setattr(settings, "trusted_signer_public_keys", {"test-signer": settings.trusted_signer_public_keys["test-signer"], "signer-to-retire": target_key.verify_key.encode().hex()})
    monkeypatch.setattr(settings, "signer_policies", {"test-signer": "active", "signer-to-retire": "retired"})
    body = _governance_authorization(root_key, public_key=target_key.verify_key.encode().hex())
    headers = {"Authorization": f"Bearer {admin_token}"}
    first = client.post("/signers/signer-to-retire/trust-changes", headers=headers, json=body)
    second = client.post("/signers/signer-to-retire/trust-changes", headers=headers, json=body)
    assert first.status_code == 200
    assert second.status_code == 409


def test_new_signer_enrollment_requires_independent_governance_signature(client, db_session, monkeypatch):
    from backend.config import settings
    root_key = SigningKey.generate()
    new_key = SigningKey.generate()
    admin_token = "admin-token-enrollment-test"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:authorized-01"})
    monkeypatch.setattr(settings, "governance_authority_public_key", root_key.verify_key.encode().hex())
    body = _governance_authorization(
        root_key, authorization_id="gov-auth-enroll-0001", signer_id="newly-enrolled-signer",
        public_key=new_key.verify_key.encode().hex(), prior_status="absent", new_status="active",
    )
    response = client.post("/signers/newly-enrolled-signer/trust-changes",
                           headers={"Authorization": f"Bearer {admin_token}"}, json=body)
    assert response.status_code == 200, response.text
    assert response.json()["evidence"]["authorization_stage"] == "pre-deployment"
    event = db_session.query(__import__("backend.models", fromlist=["Event"]).Event).filter_by(name="Signer.TrustEnrollmentAuthorized").one()
    assert event.payload["public_key_fingerprint_sha256"]


def test_governance_root_rotation_chain_reconstructs_from_bootstrap_anchor(db_session):
    from types import SimpleNamespace
    from backend.ledger.trust import verify_governance_root_rotation_chain
    root0, root1, root2 = SigningKey.generate(), SigningKey.generate(), SigningKey.generate()
    custodians = {f"custodian-{i}": SigningKey.generate() for i in range(3)}
    recovery_public = {name: key.verify_key.encode().hex() for name, key in custodians.items()}
    def event(rotation_id, prior, successor, signer):
        now = int(time.time())
        body = {"rotation_id": rotation_id, "prior_public_key": prior, "new_public_key": successor,
                "reason": "Scheduled root key replacement", "change_reference": rotation_id,
                "issued_at": now - 1, "expires_at": now + 600}
        signature = signer.sign(canonical_json_bytes(body)).signature.hex()
        recovery = {name: key.sign(canonical_json_bytes(body)).signature.hex() for name, key in list(custodians.items())[:2]}
        return SimpleNamespace(name="Governance.RootRotated", payload={**body, "governance_signature": signature, "recovery_signatures": recovery})
    events = [
        event("root-rotation-0001", root0.verify_key.encode().hex(), root1.verify_key.encode().hex(), root0),
        event("root-rotation-0002", root1.verify_key.encode().hex(), root2.verify_key.encode().hex(), root1),
    ]
    assert verify_governance_root_rotation_chain(events, root0.verify_key.encode().hex(), root2.verify_key.encode().hex(), recovery_public, 2) == (True, None)
    assert verify_governance_root_rotation_chain(events, root0.verify_key.encode().hex(), root1.verify_key.encode().hex(), recovery_public, 2)[0] is False
    tampered = SimpleNamespace(name="Governance.RootRotated", payload={**events[0].payload, "new_public_key": root2.verify_key.encode().hex()})
    assert verify_governance_root_rotation_chain([tampered], root0.verify_key.encode().hex(), root2.verify_key.encode().hex(), recovery_public, 2)[0] is False


def test_governance_root_rotation_endpoint_records_only_current_root_signed_successor(client, db_session, monkeypatch):
    from backend.config import settings
    root = SigningKey.generate()
    successor = SigningKey.generate()
    admin_token = "admin-token-root-rotation"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:root-custodian"})
    monkeypatch.setattr(settings, "governance_bootstrap_public_key", root.verify_key.encode().hex())
    monkeypatch.setattr(settings, "governance_authority_public_key", root.verify_key.encode().hex())
    custodians = {f"custodian-{i}": SigningKey.generate() for i in range(3)}
    monkeypatch.setattr(settings, "governance_recovery_public_keys", {name: key.verify_key.encode().hex() for name, key in custodians.items()})
    monkeypatch.setattr(settings, "governance_recovery_threshold", 2)
    now = int(time.time())
    body = {"rotation_id": "root-rotation-test-0001", "prior_public_key": root.verify_key.encode().hex(),
            "new_public_key": successor.verify_key.encode().hex(), "reason": "Planned root key lifecycle rotation",
            "change_reference": "GOV-ROT-001", "issued_at": now - 5, "expires_at": now + 600}
    body["signature"] = root.sign(canonical_json_bytes(body)).signature.hex()
    body["recovery_signatures"] = {name: key.sign(canonical_json_bytes({k: v for k, v in body.items() if k != "signature"})).signature.hex() for name, key in list(custodians.items())[:2]}
    response = client.post("/governance/root-rotations", headers={"Authorization": f"Bearer {admin_token}"}, json=body)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "successor-authorized-not-deployed"
    listing = client.get("/governance/root-rotations", headers={"Authorization": "Bearer test-api-token"})
    assert listing.status_code == 200 and listing.json()["valid"] is True
    assert listing.json()["reason"] == "successor authorized; deployment pending"
    assert listing.json()["rotations"][0]["payload"]["new_public_key"] == successor.verify_key.encode().hex()


def test_governance_root_rotation_allows_next_rotation_after_successor_deployment(client, monkeypatch):
    from backend.config import settings
    root0, root1, root2 = SigningKey.generate(), SigningKey.generate(), SigningKey.generate()
    admin_token = "admin-token-sequential-root-rotation"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:root-custodian"})
    monkeypatch.setattr(settings, "governance_bootstrap_public_key", root0.verify_key.encode().hex())
    monkeypatch.setattr(settings, "governance_authority_public_key", root0.verify_key.encode().hex())
    custodians = {f"custodian-{i}": SigningKey.generate() for i in range(3)}
    monkeypatch.setattr(settings, "governance_recovery_public_keys", {name: key.verify_key.encode().hex() for name, key in custodians.items()})
    monkeypatch.setattr(settings, "governance_recovery_threshold", 2)
    headers = {"Authorization": f"Bearer {admin_token}"}
    def submit(rotation_id, prior, successor, key):
        now = int(time.time())
        body = {"rotation_id": rotation_id, "prior_public_key": prior.verify_key.encode().hex(),
                "new_public_key": successor.verify_key.encode().hex(), "reason": "Scheduled root replacement ceremony",
                "change_reference": rotation_id, "issued_at": now - 1, "expires_at": now + 600}
        body["signature"] = key.sign(canonical_json_bytes(body)).signature.hex()
        body["recovery_signatures"] = {name: custodian.sign(canonical_json_bytes({k: v for k, v in body.items() if k != "signature"})).signature.hex() for name, custodian in list(custodians.items())[:2]}
        return client.post("/governance/root-rotations", headers=headers, json=body)
    first = submit("root-rotation-seq-0001", root0, root1, root0)
    assert first.status_code == 200, first.text
    # Simulate separately reviewed deployment of the successor public key.
    monkeypatch.setattr(settings, "governance_authority_public_key", root1.verify_key.encode().hex())
    second = submit("root-rotation-seq-0002", root1, root2, root1)
    assert second.status_code == 200, second.text
    listing = client.get("/governance/root-rotations", headers={"Authorization": "Bearer test-api-token"})
    assert listing.json()["valid"] is True
    assert len(listing.json()["rotations"]) == 2


def test_governance_root_recovery_uses_threshold_quorum_without_compromised_root_signature(client, monkeypatch):
    from backend.config import settings
    root, successor = SigningKey.generate(), SigningKey.generate()
    custodians = {f"custodian-{i}": SigningKey.generate() for i in range(3)}
    admin_token = "admin-token-emergency-root-recovery"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:recovery-coordinator"})
    monkeypatch.setattr(settings, "governance_bootstrap_public_key", root.verify_key.encode().hex())
    monkeypatch.setattr(settings, "governance_authority_public_key", root.verify_key.encode().hex())
    monkeypatch.setattr(settings, "governance_recovery_public_keys", {name: key.verify_key.encode().hex() for name, key in custodians.items()})
    monkeypatch.setattr(settings, "governance_recovery_threshold", 2)
    now = int(time.time())
    body = {"recovery_id": "emergency-recovery-0001", "prior_public_key": root.verify_key.encode().hex(),
        "new_public_key": successor.verify_key.encode().hex(), "reason": "Emergency governance root recovery",
        "change_reference": "INCIDENT-ROOT-001", "compromise_statement": "Current governance root private key is suspected compromised.",
        "issued_at": now - 1, "expires_at": now + 600}
    body["recovery_signatures"] = {name: key.sign(canonical_json_bytes(body)).signature.hex() for name, key in list(custodians.items())[:2]}
    response = client.post("/governance/root-recoveries", headers={"Authorization": f"Bearer {admin_token}"}, json=body)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "successor-authorized-not-deployed"
    listing = client.get("/governance/root-rotations", headers={"Authorization": "Bearer test-api-token"})
    assert listing.status_code == 200 and listing.json()["valid"] is True
    assert listing.json()["reason"] == "successor authorized; deployment pending"
    assert listing.json()["rotations"][0]["payload"]["recovery_id"] == "emergency-recovery-0001"
    # Deployment is a separate reviewed action; after changing the configured key, replay must close cleanly.
    monkeypatch.setattr(settings, "governance_authority_public_key", successor.verify_key.encode().hex())
    deployed_listing = client.get("/governance/root-rotations", headers={"Authorization": "Bearer test-api-token"})
    assert deployed_listing.status_code == 200 and deployed_listing.json()["valid"] is True
    assert deployed_listing.json()["reason"] is None


def test_governance_root_recovery_rejects_insufficient_quorum(client, monkeypatch):
    from backend.config import settings
    root, successor = SigningKey.generate(), SigningKey.generate()
    custodians = {f"custodian-{i}": SigningKey.generate() for i in range(3)}
    admin_token = "admin-token-insufficient-root-recovery"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:recovery-coordinator"})
    monkeypatch.setattr(settings, "governance_bootstrap_public_key", root.verify_key.encode().hex())
    monkeypatch.setattr(settings, "governance_authority_public_key", root.verify_key.encode().hex())
    monkeypatch.setattr(settings, "governance_recovery_public_keys", {name: key.verify_key.encode().hex() for name, key in custodians.items()})
    monkeypatch.setattr(settings, "governance_recovery_threshold", 2)
    now = int(time.time())
    body = {"recovery_id": "emergency-recovery-0002", "prior_public_key": root.verify_key.encode().hex(),
        "new_public_key": successor.verify_key.encode().hex(), "reason": "Emergency governance root recovery",
        "change_reference": "INCIDENT-ROOT-002", "compromise_statement": "Current governance root private key is suspected compromised.",
        "issued_at": now - 1, "expires_at": now + 600}
    body["recovery_signatures"] = {"custodian-0": custodians["custodian-0"].sign(canonical_json_bytes(body)).signature.hex()}
    response = client.post("/governance/root-recoveries", headers={"Authorization": f"Bearer {admin_token}"}, json=body)
    assert response.status_code == 403 and "quorum not met" in response.text


def test_recovery_quorum_rejects_duplicate_custodian_public_keys():
    from backend.ledger.trust import verify_governance_recovery_quorum
    key = SigningKey.generate()
    public = key.verify_key.encode().hex()
    fields = {"recovery_id": "duplicate-custodian-test"}
    signature = key.sign(canonical_json_bytes(fields)).signature.hex()
    ok, reason = verify_governance_recovery_quorum({"custodian-a": public, "custodian-b": public}, 2,
        fields, {"custodian-a": signature, "custodian-b": signature})
    assert ok is False and "distinct public keys" in reason


def test_legacy_root_rotation_without_recovery_signatures_remains_reconstructable():
    from types import SimpleNamespace
    from backend.ledger.trust import verify_governance_root_rotation_chain
    root, successor = SigningKey.generate(), SigningKey.generate()
    now = int(time.time())
    fields = {"rotation_id": "legacy-root-rotation-0001", "prior_public_key": root.verify_key.encode().hex(),
        "new_public_key": successor.verify_key.encode().hex(), "reason": "Legacy authorized root rotation",
        "change_reference": "LEGACY-ROT-001", "issued_at": now - 1, "expires_at": now + 600}
    signature = root.sign(canonical_json_bytes(fields)).signature.hex()
    event = SimpleNamespace(name="Governance.RootRotated", payload={**fields, "governance_signature": signature,
        "activation_stage": "authorized-not-deployed"})
    assert verify_governance_root_rotation_chain([event], root.verify_key.encode().hex(),
        root.verify_key.encode().hex()) == (True, "successor authorized; deployment pending")


def _governance_evidence_request(custodians, **overrides):
    now = int(time.time())
    body = {
        "attestation_id": "gov-evidence-attestation-0001",
        "attestation_type": "custody-ceremony",
        "subject": "Governance root bootstrap custody ceremony",
        "evidence_reference": "vault://governance-register/ceremony-2026-12-05",
        "evidence_sha256": "a" * 64,
        "assertion": "Custodians reviewed and recorded the governance bootstrap public-key fingerprint.",
        "verification_method": "Independent second-channel fingerprint comparison and signed custody minutes.",
        "observed_at": now - 30, "issued_at": now - 5, "expires_at": now + 600,
        "deployment_commit": "6f69a1f42a758e5abc11e420c3ce03c1051fb79f",
        "configuration_sha256": "b" * 64,
    }
    body.update(overrides)
    body["recovery_signatures"] = {
        name: key.sign(canonical_json_bytes(body)).signature.hex()
        for name, key in list(custodians.items())[:2]
    }
    return body


def test_governance_evidence_attestation_records_quorum_and_ledger_evidence(client, db_session, monkeypatch):
    from backend.config import settings
    from backend.ledger.verify import verify_ledger
    custodians = {f"custodian-{i}": SigningKey.generate() for i in range(3)}
    monkeypatch.setattr(settings, "governance_recovery_public_keys", {name: key.verify_key.encode().hex() for name, key in custodians.items()})
    monkeypatch.setattr(settings, "governance_recovery_threshold", 2)
    admin_token = "admin-token-governance-evidence"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:evidence-steward"})
    body = _governance_evidence_request(custodians)
    response = client.post("/governance/evidence-attestations", headers={"Authorization": f"Bearer {admin_token}"}, json=body)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == "recorded" and result["custodian_quorum"] == "2/2"
    assert "not-independently-fetched-or-verified" in result["attestation_semantics"]
    assert verify_ledger(db_session, settings.trusted_signer_public_keys, settings.signer_policies)["valid"] is True
    listing = client.get("/governance/evidence-attestations", headers={"Authorization": "Bearer test-api-token"})
    assert listing.status_code == 200 and listing.json()["ledger_valid"] is True
    assert listing.json()["attestations"][0]["payload"]["actor_id"] == "operator:evidence-steward"


def test_governance_evidence_attestation_rejects_insufficient_quorum(client, monkeypatch):
    from backend.config import settings
    custodians = {f"custodian-{i}": SigningKey.generate() for i in range(3)}
    monkeypatch.setattr(settings, "governance_recovery_public_keys", {name: key.verify_key.encode().hex() for name, key in custodians.items()})
    monkeypatch.setattr(settings, "governance_recovery_threshold", 2)
    admin_token = "admin-token-governance-evidence-insufficient"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:evidence-steward"})
    body = _governance_evidence_request(custodians)
    body["recovery_signatures"] = {"custodian-0": custodians["custodian-0"].sign(canonical_json_bytes({k: v for k, v in body.items() if k != "recovery_signatures"})).signature.hex()}
    response = client.post("/governance/evidence-attestations", headers={"Authorization": f"Bearer {admin_token}"}, json=body)
    assert response.status_code == 403 and "quorum not met" in response.text


def test_governance_evidence_attestation_rejects_duplicate_id_and_expired_window(client, monkeypatch):
    from backend.config import settings
    custodians = {f"custodian-{i}": SigningKey.generate() for i in range(3)}
    monkeypatch.setattr(settings, "governance_recovery_public_keys", {name: key.verify_key.encode().hex() for name, key in custodians.items()})
    monkeypatch.setattr(settings, "governance_recovery_threshold", 2)
    admin_token = "admin-token-governance-evidence-duplicate"
    monkeypatch.setattr(settings, "api_tokens", {admin_token: ["signers:admin"]})
    monkeypatch.setattr(settings, "api_token_principals", {admin_token: "operator:evidence-steward"})
    headers = {"Authorization": f"Bearer {admin_token}"}
    body = _governance_evidence_request(custodians)
    first = client.post("/governance/evidence-attestations", headers=headers, json=body)
    assert first.status_code == 200, first.text
    replay = client.post("/governance/evidence-attestations", headers=headers, json=body)
    assert replay.status_code == 409
    expired = _governance_evidence_request(custodians, attestation_id="gov-evidence-attestation-0002",
        issued_at=int(time.time()) - 2000, expires_at=int(time.time()) - 1000)
    expired["recovery_signatures"] = {name: key.sign(canonical_json_bytes({k: v for k, v in expired.items() if k != "recovery_signatures"})).signature.hex() for name, key in list(custodians.items())[:2]}
    rejected = client.post("/governance/evidence-attestations", headers=headers, json=expired)
    assert rejected.status_code == 422 and "expired" in rejected.text
