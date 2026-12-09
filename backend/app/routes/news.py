from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.news import NewsArticle
from app.services.news_service import refresh_news

router = APIRouter(prefix="/api/news", tags=["Cybersecurity News"])


@router.get("/")
async def list_news(
    q: str | None = Query(default=None),
    category: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(NewsArticle)
    if q and q.strip():
        term = f"%{q.strip()}%"
        query = query.filter(
            or_(
                NewsArticle.title.ilike(term),
                NewsArticle.description.ilike(term),
                NewsArticle.publisher.ilike(term),
            )
        )
    if category and category.lower() != "all":
        query = query.filter(func.lower(NewsArticle.category) == category.strip().lower())

    total = query.count()
    rows = (
        query.order_by(NewsArticle.published_at.desc(), NewsArticle.retrieved_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return {
        "items": [
            {
                "id": row.id,
                "title": row.title,
                "description": row.description,
                "summary": row.summary,
                "publisher": row.publisher,
                "category": row.category,
                "url": row.url,
                "published_at": row.published_at.isoformat() if row.published_at else None,
                "retrieved_at": row.retrieved_at.isoformat(),
            }
            for row in rows
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }


@router.post("/refresh")
async def refresh_news_feed(db: Session = Depends(get_db)):
    try:
        return await refresh_news(db)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"News refresh failed: {exc}") from exc
