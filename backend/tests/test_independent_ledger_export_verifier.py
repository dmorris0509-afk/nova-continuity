import hashlib
import json
from nacl.signing import SigningKey
from scripts.verify_ledger_export import verify_export


def canon(x): return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
def sha(x): return hashlib.sha256(x).hexdigest()


def make_export():
    operational = SigningKey.generate()
    custodians = {"custodian-a": SigningKey.generate(), "custodian-b": SigningKey.generate()}
    recovery = {k: v.verify_key.encode().hex() for k, v in custodians.items()}
    fields = {"attestation_id": "attestation-replay-001", "attestation_type": "custody-ceremony", "subject": "Bootstrap custody", "evidence_reference": "vault://record/1", "evidence_sha256": "a" * 64, "assertion": "The public key fingerprint was independently reviewed by custodians.", "verification_method": "Second-channel fingerprint comparison.", "observed_at": 1800000000, "issued_at": 1800000000, "expires_at": 1800003600, "deployment_commit": None, "configuration_sha256": None}
    payload = {**fields, "recovery_signatures": {k: v.sign(canon(fields)).signature.hex() for k, v in custodians.items()}, "recovery_threshold": 2, "configured_custodian_ids": sorted(recovery), "submitted_custodian_ids": sorted(recovery), "evidence_reference_sha256": sha(b"vault://record/1"), "actor_id": "operator:test", "attestation_semantics": "custodian-quorum-attested; evidence-content-not-independently-fetched-or-verified"}
    event = {"seq": 1, "id": "event-1", "timestamp": 1800000000, "name": "Governance.EvidenceAttested", "parentId": None, "payload": payload, "metadata": {"source": "test"}, "created_at": "2026-12-05T12:00:00+00:00"}
    bound = sha(canon({"id": event["id"], "timestamp": event["timestamp"], "name": event["name"], "parentId": None, "payload": payload, "metadata": event["metadata"]}))
    body = {"prev_hash": None, "event_binding": bound, "event_seq": 1, "created_at": "2026-12-05T12:00:00+00:00", "signer_id": "operational-signer", "binding_version": 3}
    chain = sha(canon(body))
    record = {"seq": 1, "event_seq": 1, "prev_hash": None, "payload_hash": bound, "chain_hash": chain, "signature_hex": operational.sign(bytes.fromhex(chain)).signature.hex(), "signer_id": "operational-signer", "binding_version": 3, "created_at": "2026-12-05T12:00:00+00:00"}
    export = {"events": [event], "ledger": [record], "legacy_event_baselines": []}
    trust = {"trusted_signer_public_keys": {"operational-signer": operational.verify_key.encode().hex()}, "signer_policies": {}, "governance_recovery_public_keys": recovery, "governance_recovery_threshold": 2}
    return export, trust


def test_valid_export_replays_and_reconciles_attestation():
    export, trust = make_export()
    first = verify_export(export, trust)
    assert first == verify_export(export, trust)
    assert first["status"] == "PASS"
    assert first["cryptographically_processed_records"] == 1
    assert first["attestations"][0]["status"] == "PASS"


def test_event_payload_tampering_fails_ledger_replay():
    export, trust = make_export()
    export["events"][0]["payload"]["assertion"] = "changed assertion"
    assert verify_export(export, trust)["status"] == "FAIL"


def test_invalid_operational_signature_fails():
    export, trust = make_export()
    export["ledger"][0]["signature_hex"] = "00" * 64
    assert verify_export(export, trust)["status"] == "FAIL"


def test_missing_event_ledger_coverage_fails():
    export, trust = make_export()
    export["events"].append({"seq": 2, "id": "event-2", "timestamp": 1, "name": "Unledgered", "payload": {}, "metadata": {}})
    assert any("neither ledgered nor classified" in e for e in verify_export(export, trust)["errors"])


def test_ledger_sequence_gap_fails():
    export, trust = make_export()
    export["ledger"][0]["seq"] = 2
    assert verify_export(export, trust)["status"] == "FAIL"


def test_attestation_quorum_tampering_fails():
    export, trust = make_export()
    export["events"][0]["payload"]["recovery_signatures"]["custodian-a"] = "00" * 64
    result = verify_export(export, trust)
    assert result["status"] == "FAIL"
    assert result["attestations"][0]["status"] == "FAIL"


def test_recovery_key_alias_fails():
    export, trust = make_export()
    trust["governance_recovery_public_keys"]["alias"] = trust["governance_recovery_public_keys"]["custodian-a"]
    assert verify_export(export, trust)["status"] == "FAIL"


def test_legacy_unledgered_event_is_incomplete_not_pass():
    export, trust = make_export()
    export["events"].append({"seq": 2, "id": "legacy-2", "timestamp": 1, "name": "Legacy", "payload": {}, "metadata": {}})
    export["legacy_event_baselines"] = [{"event_seq": 2, "event_id": "legacy-2", "classification": "pre-ledger-unsigned"}]
    result = verify_export(export, trust)
    assert result["status"] == "INCOMPLETE"


def test_missing_attestation_event_ledger_record_fails():
    export, trust = make_export()
    export["ledger"].clear()
    result = verify_export(export, trust)
    assert result["status"] == "FAIL"
    assert result["attestations"][0]["status"] == "FAIL"
