import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool
from sqlalchemy.orm import sessionmaker, Session
from nacl.signing import SigningKey
from fastapi.testclient import TestClient

@pytest.fixture(scope="session")
def test_signing_key_hex():
    return SigningKey.generate().encode().hex()

@pytest.fixture(autouse=True)
def configure_signer(monkeypatch, test_signing_key_hex):
    from backend.config import settings
    monkeypatch.setattr(settings, "ledger_signer_key", test_signing_key_hex)
    monkeypatch.setattr(settings, "ledger_signer_id", "test-signer")
    from nacl.signing import SigningKey
    public_key = SigningKey(bytes.fromhex(test_signing_key_hex)).verify_key.encode().hex()
    monkeypatch.setattr(settings, "trusted_signer_public_keys", {"test-signer": public_key})
    monkeypatch.setattr(settings, "api_tokens", {})
    monkeypatch.setattr(settings, "api_auth_token", "test-api-token")
    monkeypatch.setattr(settings, "env", "test")
    original_execute = Session.execute
    def compatible_execute(self, statement, *args, **kwargs):
        if isinstance(statement, str):
            statement = text(statement)
        return original_execute(self, statement, *args, **kwargs)
    monkeypatch.setattr(Session, "execute", compatible_execute)

@pytest.fixture
def db_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    yield engine
    engine.dispose()

@pytest.fixture
def db_session(db_engine):
    from backend.models import Base
    from backend import contracts
    Base.metadata.create_all(bind=db_engine)
    session = sessionmaker(bind=db_engine, expire_on_commit=False)()
    yield session
    session.close()
    Base.metadata.drop_all(bind=db_engine)

@pytest.fixture
def client(db_session):
    from backend.db import get_db
    import backend.main as mainmod
    def override_get_db():
        yield db_session
    mainmod.app.dependency_overrides[get_db] = override_get_db
    with TestClient(mainmod.app, headers={"Authorization": "Bearer test-api-token"}) as test_client:
        yield test_client
    mainmod.app.dependency_overrides.clear()
