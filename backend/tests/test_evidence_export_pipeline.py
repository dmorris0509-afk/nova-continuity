import json
import os
from pathlib import Path
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from nacl.signing import SigningKey
from backend.models import Base
from backend.ledger.append import append_event_with_ledger
from backend.ledger.crypto import LocalSigner
from scripts.export_ledger_evidence import build_package
from scripts.sign_evidence_manifest import sign_manifest
from scripts.verify_evidence_package import verify_package
from scripts.verify_ledger_export import verify_export


def _fixture(tmp_path):
    db_path = tmp_path / "source.sqlite"
    engine = create_engine(f"sqlite:///{db_path}", future=True)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    operational = SigningKey.generate()
    append_event_with_ledger(session, {"id": "evt-export-001", "name": "Export.Test", "timestamp": 1800000000, "payload": {"value": "immutable"}, "metadata": {"origin": "test"}}, LocalSigner(operational.encode().hex()), signer_id="operational-test")
    session.close()
    custody = SigningKey.generate()
    key_path = tmp_path / "custody.key"
    key_path.write_text(custody.encode().hex())
    os.chmod(key_path, 0o600)
    trust = {"trusted_signer_public_keys": {"operational-test": operational.verify_key.encode().hex()}, "signer_policies": {}, "governance_recovery_public_keys": {}, "governance_recovery_threshold": 0}
    return engine, key_path, custody, trust


def test_export_package_is_signed_readable_and_replayable(tmp_path):
    engine, key_path, custody, trust = _fixture(tmp_path)
    package = tmp_path / "package"
    try:
        result = build_package(engine, package, "test-db-primary")
        sign_manifest(package, key_path)
        verified = verify_package(package, custody.verify_key.encode().hex())
        assert verified["status"] == "PASS"
        export = json.loads((package / "ledger-export.json").read_text())
        replay = verify_export(export, trust)
        assert replay["status"] == "PASS"
        assert result["manifest"]["record_counts"] == {"events": 1, "ledger": 1, "legacy_event_baselines": 0}
        assert result["manifest"]["source_id"] == "test-db-primary"
    finally: engine.dispose()


def test_export_refuses_nonempty_destination(tmp_path):
    engine, key_path, _, _ = _fixture(tmp_path)
    target = tmp_path / "occupied"; target.mkdir(); (target / "keep.txt").write_text("keep")
    try:
        with pytest.raises(ValueError, match="must be empty"):
            build_package(engine, target, "test-db-primary")
        assert (target / "keep.txt").read_text() == "keep"
    finally: engine.dispose()


def test_offline_signer_rejects_insecure_key_permissions(tmp_path):
    engine, key_path, _, _ = _fixture(tmp_path)
    os.chmod(key_path, 0o644)
    try:
        package = tmp_path / "unsigned-package"
        build_package(engine, package, "test-db-primary")
        with pytest.raises(ValueError, match="permissions"):
            sign_manifest(package, key_path)
    finally: engine.dispose()


def test_manifest_signature_and_export_tampering_are_detected(tmp_path):
    engine, key_path, custody, _ = _fixture(tmp_path)
    package = tmp_path / "package"
    try:
        build_package(engine, package, "test-db-primary")
        sign_manifest(package, key_path)
        export_path = package / "ledger-export.json"
        export_path.write_text(export_path.read_text() + " ")
        result = verify_package(package, custody.verify_key.encode().hex())
        assert result["status"] == "FAIL"
        assert "export SHA-256 does not match manifest" in result["errors"]
    finally: engine.dispose()


def test_manifest_requires_out_of_band_trust_anchor(tmp_path):
    engine, key_path, _, _ = _fixture(tmp_path)
    package = tmp_path / "package"
    try:
        build_package(engine, package, "test-db-primary")
        sign_manifest(package, key_path)
        wrong = SigningKey.generate().verify_key.encode().hex()
        assert verify_package(package, wrong)["status"] == "FAIL"
    finally: engine.dispose()


def test_manifest_metadata_tampering_invalidates_signature(tmp_path):
    engine, key_path, custody, _ = _fixture(tmp_path)
    package = tmp_path / "package"
    try:
        build_package(engine, package, "test-db-primary")
        sign_manifest(package, key_path)
        manifest_path = package / "manifest.json"
        envelope = json.loads(manifest_path.read_text())
        envelope["manifest"]["source_id"] = "substituted-database"
        manifest_path.write_text(json.dumps(envelope))
        result = verify_package(package, custody.verify_key.encode().hex())
        assert result["status"] == "FAIL"
        assert "manifest signature invalid" in result["errors"]
    finally: engine.dispose()


def test_attestation_cannot_pass_when_its_ledger_record_is_tampered(tmp_path):
    from backend.tests.test_independent_ledger_export_verifier import make_export
    export, trust = make_export()
    export["ledger"][0]["signature_hex"] = "00" * 64
    result = verify_export(export, trust)
    assert result["status"] == "FAIL"
    assert result["attestations"][0]["status"] == "FAIL"
    assert any("ledger record failed independent chain" in error for error in result["attestations"][0]["errors"])


def test_offline_signer_refuses_to_sign_tampered_export(tmp_path):
    engine, key_path, _, _ = _fixture(tmp_path)
    package = tmp_path / "unsigned-package"
    try:
        build_package(engine, package, "test-db-primary")
        export_path = package / "ledger-export.json"
        export_path.write_text(export_path.read_text() + " ")
        with pytest.raises(ValueError, match="do not match unsigned manifest"):
            sign_manifest(package, key_path)
    finally: engine.dispose()
