from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    vendor = Column(String(255), nullable=True, index=True)
    product = Column(String(255), nullable=True, index=True)
    product_version = Column(String(255), nullable=True)
    environment = Column(String(100), nullable=True)
    internet_facing = Column(Boolean, default=False, nullable=False)
    criticality = Column(String(32), default="medium", nullable=False)
    notes = Column(Text, nullable=True)
    owner_username = Column(String(255), nullable=False, default="", index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
