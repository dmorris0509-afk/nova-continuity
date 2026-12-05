"""Fail-closed validation for production container configuration."""
import re

from backend.config import settings
from backend.ledger.crypto import LocalSigner
from backend.ledger.trust import VALID_SIGNER_STATUSES

_ALLOWED_SCOPES = {
    "events:read", "events:write", "receipts:read", "receipts:write",
    "files:read", "files:write", "transitions:write", "ledger:verify", "signers:admin",
}
_PLACEHOLDER_MARKERS = ("replace_with", "changeme", "example", "placeholder", "your_")


def validate_production_configuration(config=settings):
    """Raise ValueError for missing, placeholder, weak, or inconsistent prod secrets."""
    problems = []

    def real_secret(label, value, minimum=24):
        if not isinstance(value, str) or len(value) < minimum:
            problems.append(f"{label} must contain at least {minimum} characters")
            return False
        if any(marker in value.lower() for marker in _PLACEHOLDER_MARKERS):
            problems.append(f"{label} must not contain a placeholder value")
            return False
        return True

    real_secret("POSTGRES_PASSWORD", getattr(config, "postgres_password", None), 24)

    if getattr(config, "api_auth_token", None):
        problems.append("API_AUTH_TOKEN compatibility fallback is forbidden in production; use scoped API_TOKENS")

    tokens = getattr(config, "api_tokens", None) or {}
    if not isinstance(tokens, dict) or not tokens:
        problems.append("API_TOKENS must define at least one scoped bearer token")
    else:
        for token, scopes in tokens.items():
            if not real_secret("API_TOKENS entry", token, 32):
                continue
            if not isinstance(scopes, list) or not scopes or "*" in scopes:
                problems.append("API_TOKENS entries must use non-empty explicit scopes; wildcard is forbidden")
                continue
            unknown = set(scopes) - _ALLOWED_SCOPES
            if unknown:
                problems.append("API_TOKENS contains unsupported scope names")

    principals = getattr(config, "api_token_principals", None) or {}
    if not isinstance(principals, dict):
        problems.append("API_TOKEN_PRINCIPALS must map administrative tokens to attributable principal IDs")
    else:
        for token, principal in principals.items():
            if not isinstance(tokens, dict) or token not in tokens or "signers:admin" not in (tokens.get(token) or []):
                problems.append("API_TOKEN_PRINCIPALS may only identify configured signers:admin tokens")
                break
            if not isinstance(principal, str) or not principal.strip() or len(principal) > 200:
                problems.append("API_TOKEN_PRINCIPALS values must be non-empty attributable principal IDs")
                break
        admin_tokens = {token for token, scopes in tokens.items() if isinstance(scopes, list) and "signers:admin" in scopes} if isinstance(tokens, dict) else set()
        if admin_tokens != set(principals):
            problems.append("every signers:admin token must have exactly one API_TOKEN_PRINCIPALS identity")

    signer_key = getattr(config, "ledger_signer_key", None)
    signer_id = getattr(config, "ledger_signer_id", None)
    trusted = getattr(config, "trusted_signer_public_keys", None) or {}
    policies = getattr(config, "signer_policies", None) or {}
    if not isinstance(signer_id, str) or not signer_id.strip() or any(x in signer_id.lower() for x in _PLACEHOLDER_MARKERS):
        problems.append("LEDGER_SIGNER_ID must be a non-placeholder identifier")
    signer = None
    if not isinstance(signer_key, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", signer_key):
        problems.append("LEDGER_SIGNER_KEY must be exactly 32 bytes encoded as 64 hexadecimal characters")
    else:
        try:
            signer = LocalSigner(signer_key)
        except ValueError:
            problems.append("LEDGER_SIGNER_KEY is not a valid Ed25519 private key")

    if not isinstance(trusted, dict) or not trusted:
        problems.append("TRUSTED_SIGNER_PUBLIC_KEYS must contain at least one trusted signer")
    else:
        for key_id, public_hex in trusted.items():
            if not isinstance(public_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", public_hex):
                problems.append("TRUSTED_SIGNER_PUBLIC_KEYS values must be 32-byte hexadecimal public keys")
                break
        if signer and signer_id and trusted.get(signer_id, "").lower() != signer.public_key_hex().lower():
            problems.append("active signer public key does not match its trusted signer registry entry")
    if not isinstance(policies, dict) or set(policies) != set(trusted):
        problems.append("SIGNER_POLICIES must define exactly one lifecycle status for every trusted signer")
    else:
        invalid_statuses = set(policies.values()) - VALID_SIGNER_STATUSES
        if invalid_statuses:
            problems.append("SIGNER_POLICIES statuses must be active, retired, or revoked")
        if signer_id and policies.get(signer_id) != "active":
            problems.append("LEDGER_SIGNER_ID must have active lifecycle status to sign")

    governance_key = getattr(config, "governance_authority_public_key", None)
    if not isinstance(governance_key, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", governance_key):
        problems.append("GOVERNANCE_AUTHORITY_PUBLIC_KEY must be a 32-byte Ed25519 public key encoded as 64 hexadecimal characters")
    bootstrap_key = getattr(config, "governance_bootstrap_public_key", None)
    if not isinstance(bootstrap_key, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", bootstrap_key):
        problems.append("GOVERNANCE_BOOTSTRAP_PUBLIC_KEY must be a 32-byte Ed25519 public key encoded as 64 hexadecimal characters")
    recovery_keys = getattr(config, "governance_recovery_public_keys", None) or {}
    recovery_threshold = getattr(config, "governance_recovery_threshold", 0)
    if not isinstance(recovery_keys, dict) or len(recovery_keys) < 2:
        problems.append("GOVERNANCE_RECOVERY_PUBLIC_KEYS must define at least two independent custodian public keys")
    elif any(not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", v) for k, v in recovery_keys.items()):
        problems.append("GOVERNANCE_RECOVERY_PUBLIC_KEYS must map custodian IDs to 32-byte Ed25519 public keys")
    elif len({value.lower() for value in recovery_keys.values()}) != len(recovery_keys):
        problems.append("GOVERNANCE_RECOVERY_PUBLIC_KEYS must use distinct public keys for each custodian")
    elif any(value.lower() in {str(governance_key or "").lower(), str(bootstrap_key or "").lower()} for value in recovery_keys.values()):
        problems.append("recovery custodian keys must be distinct from governance root and bootstrap keys")
    if not isinstance(recovery_threshold, int) or isinstance(recovery_threshold, bool) or recovery_threshold < 2 or (isinstance(recovery_keys, dict) and recovery_threshold > len(recovery_keys)):
        problems.append("GOVERNANCE_RECOVERY_THRESHOLD must be at least 2 and no greater than the configured custodian count")

    database_url = getattr(config, "database_url", "")
    if not isinstance(database_url, str) or not database_url.startswith("postgresql+psycopg://"):
        problems.append("production DATABASE_URL must use the PostgreSQL psycopg driver")

    if problems:
        raise ValueError("production configuration rejected: " + "; ".join(problems))
    return True


if __name__ == "__main__":
    validate_production_configuration()
    print("production configuration validation: PASS")
