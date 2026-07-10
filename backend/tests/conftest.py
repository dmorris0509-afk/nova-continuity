import os
import pytest
import uuid

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Ensure environment variable for dev signer is set before importing modules that read settings
from nacl.signing import SigningKey

# generate ephemeral key for tests
@pytest.fixture(scope="session")
def test_signing_key_hex():
    sk = SigningKey.generate()
    return sk.encode().hex()

@pytest.fixture(scope="session", autouse=True)
def set_test_env(test_signing_key_hex, monkeypatch):
    # ensure backend.config.settings will see the test key if reloaded
    monkeypatch.setenv("LEDGER_SIGNER_KEY_HEX", test_signing_key_hex)
    # Optional: set DATABASE_URL to an SQLite memory DB for unit/integration tests
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    yield

# Setup an in-memory SQLite DB with SQLAlchemy models
@pytest.fixture(scope="function")
def db_engine():
    # Use sqlite memory for fast tests. Integration tests can use Testcontainers to provision Postgres.
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    yield engine
    engine.dispose()

@pytest.fixture(scope="function")
def db_session(db_engine):
    from backend.models import Base
    from sqlalchemy.orm import sessionmaker

    Base.metadata.create_all(bind=db_engine)
    SessionLocal = sessionmaker(bind=db_engine)
    session = SessionLocal()
    yield session
    session.close()
    Base.metadata.drop_all(bind=db_engine)

# FastAPI test client
@pytest.fixture(scope="function")
def client(monkeypatch, db_session):
    # Monkeypatch the app's DB dependency to use our test session
    from fastapi.testclient import TestClient
    import backend.main as mainmod

    def get_test_db():
        try:
            yield db_session
        finally:
            pass

    # Replace dependency in main module if present
    try:
        monkeypatch.setattr(mainmod, "get_db", lambda: get_test_db())
    except Exception:
        pass

    client = TestClient(mainmod.app)
    yield client
