from pydantic import BaseSettings

class Settings(BaseSettings):
    database_url: str = "sqlite:///./events.db"
    workspace_path: str = "workspace"
    ledger_signer_key: str | None = None
    ledger_signer_id: str | None = "local-dev"
    trusted_signer_public_keys: dict[str, str] = {}
    cors_origins: list[str] = []
    api_auth_token: str | None = None
    api_tokens: dict[str, list[str]] = {}
    env: str = "dev"

    class Config:
        env_file = ".env"

settings = Settings()
