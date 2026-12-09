from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Integer, String, Text

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class NewsSourceStatus(Base):
    __tablename__ = "news_source_status"

    id = Column(Integer, primary_key=True, index=True)
    publisher = Column(String(255), unique=True, nullable=False, index=True)
    feed_url = Column(String(2000), nullable=False)
    enabled = Column(Integer, nullable=False, default=1)
    last_attempt_at = Column(DateTime(timezone=True), nullable=True)
    last_success_at = Column(DateTime(timezone=True), nullable=True)
    records_collected = Column(Integer, nullable=False, default=0)
    error_message = Column(Text, nullable=True)
