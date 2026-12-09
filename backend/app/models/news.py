from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text, UniqueConstraint

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class NewsArticle(Base):
    __tablename__ = "news_articles"

    id = Column(Integer, primary_key=True, index=True)
    external_id = Column(String(1000), nullable=False, unique=True, index=True)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    summary = Column(Text, nullable=True)
    publisher = Column(String(255), nullable=False, index=True)
    category = Column(String(64), nullable=False, index=True)
    url = Column(String(2000), nullable=False)
    image_url = Column(String(2000), nullable=True)
    published_at = Column(DateTime(timezone=True), nullable=True, index=True)
    retrieved_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint("external_id", name="uq_news_external_id"),
    )
