from types import SimpleNamespace

import pytest
from nacl.signing import SigningKey

from backend.deployment_validation import validate_production_configuration


def _valid_config():
    signing = SigningKey.generate()
    return SimpleNamespace(
        postgres_password="p" * 32,
        api_tokens={"t" * 40: ["events:read", "ledger:verify"]},
        api_token_principals={},
        ledger_signer_key=signing.encode().hex(),
        ledger_signer_id="production-signer-01",
        trusted_signer_public_keys={"production-signer-01": signing.verify_key.encode().hex()},
        signer_policies={"production-signer-01": "active"},
        governance_authority_public_key=SigningKey.generate().verify_key.encode().hex(),
        governance_bootstrap_public_key=SigningKey.generate().verify_key.encode().hex(),
        governance_recovery_public_keys={f"custodian-{i}": SigningKey.generate().verify_key.encode().hex() for i in range(3)},
        governance_recovery_threshold=2,
        database_url="postgresql+psycopg://nova:secret@db:5432/nova",
    )


def test_production_configuration_accepts_strong_consistent_secrets():
    assert validate_production_configuration(_valid_config()) is True


@pytest.mark.parametrize("change,expected", [
    (lambda c: setattr(c, "postgres_password", "REPLACE_WITH_PASSWORD"), "POSTGRES_PASSWORD"),
    (lambda c: setattr(c, "api_tokens", {"short": ["events:read"]}), "API_TOKENS entry"),
    (lambda c: setattr(c, "api_tokens", {"t" * 40: ["*"]}), "wildcard is forbidden"),
    (lambda c: setattr(c, "ledger_signer_key", "not-a-key"), "LEDGER_SIGNER_KEY"),
    (lambda c: setattr(c, "trusted_signer_public_keys", {}), "TRUSTED_SIGNER_PUBLIC_KEYS"),
    (lambda c: setattr(c, "signer_policies", {}), "SIGNER_POLICIES"),
    (lambda c: setattr(c, "signer_policies", {"production-signer-01": "retired"}), "must have active lifecycle status"),
    (lambda c: setattr(c, "database_url", "sqlite:///./events.db"), "PostgreSQL psycopg"),
    (lambda c: setattr(c, "governance_authority_public_key", "invalid"), "GOVERNANCE_AUTHORITY_PUBLIC_KEY"),
    (lambda c: setattr(c, "governance_bootstrap_public_key", "invalid"), "GOVERNANCE_BOOTSTRAP_PUBLIC_KEY"),
])
def test_production_configuration_rejects_invalid_values(change, expected):
    config = _valid_config()
    change(config)
    with pytest.raises(ValueError, match=expected):
        validate_production_configuration(config)


def test_production_configuration_rejects_signer_registry_mismatch():
    config = _valid_config()
    config.trusted_signer_public_keys[config.ledger_signer_id] = "0" * 64
    with pytest.raises(ValueError, match="does not match"):
        validate_production_configuration(config)


def test_production_configuration_rejects_legacy_wildcard_auth_fallback():
    config = _valid_config()
    config.api_auth_token = "legacy-token-value"
    with pytest.raises(ValueError, match="API_AUTH_TOKEN compatibility fallback"):
        validate_production_configuration(config)


def test_production_configuration_requires_identity_for_signer_admin_tokens():
    config = _valid_config()
    token = "a" * 40
    config.api_tokens[token] = ["signers:admin"]
    with pytest.raises(ValueError, match="every signers:admin token"):
        validate_production_configuration(config)
    config.api_token_principals = {token: "operator:darz"}
    assert validate_production_configuration(config) is True


def test_production_configuration_rejects_single_custodian_recovery():
    config = _valid_config()
    config.governance_recovery_public_keys = {"only": SigningKey.generate().verify_key.encode().hex()}
    config.governance_recovery_threshold = 1
    with pytest.raises(ValueError, match="at least two independent custodian"):
        validate_production_configuration(config)


def test_production_configuration_rejects_impossible_recovery_threshold():
    config = _valid_config()
    config.governance_recovery_threshold = 4
    with pytest.raises(ValueError, match="no greater than the configured custodian count"):
        validate_production_configuration(config)


def test_production_configuration_rejects_duplicate_recovery_custodian_keys():
    config = _valid_config()
    shared = SigningKey.generate().verify_key.encode().hex()
    config.governance_recovery_public_keys = {"custodian-a": shared, "custodian-b": shared}
    config.governance_recovery_threshold = 2
    with pytest.raises(ValueError, match="distinct public keys"):
        validate_production_configuration(config)
