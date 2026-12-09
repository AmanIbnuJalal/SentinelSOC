from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.news import NewsArticle
from app.models.news_source_status import NewsSourceStatus
from app.services.news_service import refresh_news
from app.services.auth_service import require_admin

router = APIRouter(prefix="/api/news", tags=["Cybersecurity News"])


@router.get("/")
async def list_news(
    q: str | None = Query(default=None),
    category: str | None = Query(default=None),
    sort: str = Query(default="newest"),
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
    if sort == "oldest":
        query = query.order_by(NewsArticle.published_at.asc(), NewsArticle.retrieved_at.asc())
    else:
        query = query.order_by(NewsArticle.published_at.desc(), NewsArticle.retrieved_at.desc())
    rows = (
        query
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
                "image_url": row.image_url,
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
async def refresh_news_feed(
    db: Session = Depends(get_db),
    _admin: dict = Depends(require_admin),
):
    try:
        return await refresh_news(db)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"News refresh failed: {exc}") from exc


@router.get("/sources/status")
def news_source_status(db: Session = Depends(get_db)):
    rows = db.query(NewsSourceStatus).order_by(NewsSourceStatus.publisher.asc()).all()
    return {
        "sources": [
            {
                "publisher": row.publisher,
                "feed_url": row.feed_url,
                "enabled": bool(row.enabled),
                "last_attempt_at": row.last_attempt_at.isoformat() if row.last_attempt_at else None,
                "last_success_at": row.last_success_at.isoformat() if row.last_success_at else None,
                "records_collected": row.records_collected,
                "error_message": row.error_message,
            }
            for row in rows
        ]
    }


@router.get("/{article_id}")
def get_news_detail(article_id: int, db: Session = Depends(get_db)):
    row = db.query(NewsArticle).filter(NewsArticle.id == article_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="News article not found.")

    import re

    cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", f"{row.title} {row.description}", re.IGNORECASE)))
    return {
        "id": row.id,
        "title": row.title,
        "description": row.description,
        "summary": row.summary,
        "publisher": row.publisher,
        "category": row.category,
        "url": row.url,
        "image_url": row.image_url,
        "published_at": row.published_at.isoformat() if row.published_at else None,
        "retrieved_at": row.retrieved_at.isoformat(),
        "explanation": {
            "label": "Publisher metadata summary",
            "main_finding": row.summary or row.description or row.title,
            "why_it_matters": "Cybersecurity impact should be reviewed against the original publisher report.",
            "defensive_actions": [
                "Review the original publisher article.",
                "Identify affected systems and versions in official advisories.",
                "Apply vendor patches or documented mitigations.",
                "Monitor relevant systems and retain evidence of remediation.",
            ],
            "related_cves": cves,
            "ai_generated": False,
        },
    }
