from pydantic import BaseSettings

class Settings(BaseSettings):
    database_url: str = "sqlite:///./events.db"
    postgres_password: str | None = None
    workspace_path: str = "workspace"
    ledger_signer_key: str | None = None
    ledger_signer_id: str | None = "local-dev"
    trusted_signer_public_keys: dict[str, str] = {}
    signer_policies: dict[str, str] = {}
    governance_authority_public_key: str | None = None
    governance_bootstrap_public_key: str | None = None
    governance_recovery_public_keys: dict[str, str] = {}
    governance_recovery_threshold: int = 0
    cors_origins: list[str] = []
    api_auth_token: str | None = None
    api_tokens: dict[str, list[str]] = {}
    api_token_principals: dict[str, str] = {}
    env: str = "dev"

    class Config:
        env_file = ".env"

settings = Settings()
