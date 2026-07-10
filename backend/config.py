from pydantic import BaseSettings

class Settings(BaseSettings):
    database_url: str = "sqlite:///./events.db"
    workspace_path: str = "workspace"
    ledger_signer_key: str | None = None  # hex-encoded ed25519 private key for dev
    ledger_signer_id: str | None = "local-dev"
    env: str = "dev"

    class Config:
        env_file = ".env"

settings = Settings()
