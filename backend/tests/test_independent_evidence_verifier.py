import hashlib
import json
from nacl.signing import SigningKey
from scripts.verify_governance_evidence import verify_bundle


def fixture(tmp_path):
    keys = {"custodian-a": SigningKey.generate(), "custodian-b": SigningKey.generate()}
    trust = {"recovery_public_keys": {k: v.verify_key.encode().hex() for k, v in keys.items()}, "recovery_threshold": 2}
    evidence = b"independent evidence artifact\n"
    (tmp_path / "evidence.bin").write_bytes(evidence)
    fields = {"attestation_id": "attestation-001", "attestation_type": "deployment-verification", "subject": "Release deployment", "evidence_reference": "evidence.bin", "evidence_sha256": hashlib.sha256(evidence).hexdigest(), "assertion": "Deployment evidence was collected and reviewed.", "verification_method": "SHA-256 digest and Ed25519 quorum verification", "observed_at": 1800000000, "issued_at": 1800000000, "expires_at": 1800003600, "deployment_commit": "a" * 40, "configuration_sha256": "b" * 64}
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    payload = {**fields, "recovery_signatures": {k: v.sign(canonical).signature.hex() for k, v in keys.items()}}
    return {"attestations": [{"payload": payload}]}, trust, tmp_path, payload


def test_valid_bundle_passes_and_is_reproducible(tmp_path):
    bundle, trust, root, _ = fixture(tmp_path)
    kwargs = dict(evidence_root=root, expected_commit="a" * 40, expected_config="b" * 64)
    first = verify_bundle(bundle, trust, **kwargs)
    second = verify_bundle(bundle, trust, **kwargs)
    assert first == second
    assert first["status"] == "PASS"


def test_tampered_evidence_fails(tmp_path):
    bundle, trust, root, _ = fixture(tmp_path)
    (root / "evidence.bin").write_bytes(b"tampered")
    result = verify_bundle(bundle, trust, root, "a" * 40, "b" * 64)
    assert result["status"] == "FAIL"
    assert "evidence content hash mismatch" in result["attestations"][0]["errors"]


def test_missing_evidence_is_unverifiable_not_pass(tmp_path):
    bundle, trust, root, _ = fixture(tmp_path)
    (root / "evidence.bin").unlink()
    result = verify_bundle(bundle, trust, root, "a" * 40, "b" * 64)
    assert result["status"] == "UNVERIFIABLE"


def test_invalid_signature_fails(tmp_path):
    bundle, trust, root, payload = fixture(tmp_path)
    payload["recovery_signatures"]["custodian-a"] = "00" * 64
    result = verify_bundle(bundle, trust, root, "a" * 40, "b" * 64)
    assert result["status"] == "FAIL"


def test_duplicate_custodian_key_aliases_fail(tmp_path):
    bundle, trust, root, _ = fixture(tmp_path)
    trust["recovery_public_keys"]["alias-a"] = trust["recovery_public_keys"]["custodian-a"]
    result = verify_bundle(bundle, trust, root, "a" * 40, "b" * 64)
    assert result["status"] == "FAIL"


def test_deployment_commit_and_config_mismatch_fail(tmp_path):
    bundle, trust, root, _ = fixture(tmp_path)
    result = verify_bundle(bundle, trust, root, "c" * 40, "d" * 64)
    assert result["status"] == "FAIL"


def test_absent_external_deployment_comparators_are_unverifiable(tmp_path):
    bundle, trust, root, _ = fixture(tmp_path)
    result = verify_bundle(bundle, trust, root)
    assert result["status"] == "UNVERIFIABLE"


def test_duplicate_attestation_ids_fail(tmp_path):
    bundle, trust, root, _ = fixture(tmp_path)
    bundle["attestations"].append(bundle["attestations"][0])
    result = verify_bundle(bundle, trust, root, "a" * 40, "b" * 64)
    assert result["status"] == "FAIL"
