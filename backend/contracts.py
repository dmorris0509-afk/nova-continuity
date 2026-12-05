from sqlalchemy import Column, String, Integer, Boolean, JSON, UniqueConstraint
from backend.models import Base

class Contract(Base):
    __tablename__ = "contracts"
    __table_args__ = (UniqueConstraint("entity_type", "action", "version", name="uq_contract_version"),)
    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    entity_type = Column(String, nullable=False, index=True)
    action = Column(String, nullable=False, index=True)
    schema = Column(JSON, nullable=False)
    version = Column(Integer, nullable=False)
    active = Column(Boolean, nullable=False, default=True)
