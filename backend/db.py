from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.config import settings

# Use SQLAlchemy engine - synchronous
engine = create_engine(settings.database_url, future=True)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def get_db():
    """FastAPI dependency that yields a SQLAlchemy Session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create DB tables based on models' metadata. Useful for dev when not using Alembic."""
    from backend.models import Base

    Base.metadata.create_all(bind=engine)
