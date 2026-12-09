import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, engine, get_db
from app.models import (  # noqa: F401
    AffectedProduct,
    Asset,
    EpssSnapshot,
    Indicator,
    NewsArticle,
    NewsSourceStatus,
    PrioritizationConfig,
    SyncStatus,
    Vulnerability,
    VulnerabilityCwe,
    VulnerabilityReference,
)
from app.routes.dashboard import router as dashboard_router
from app.routes.indicators import router as indicators_router
from app.routes.news import router as news_router
from app.routes.assistant import router as assistant_router
from app.routes.assets import router as assets_router
from app.routes.admin import router as admin_router
from app.routes.sync import router as sync_router
from app.routes.vulnerabilities import router as vulnerabilities_router
from app.services.sync_manager import start_scheduler, stop_scheduler

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

Base.metadata.create_all(bind=engine)


def _ensure_sqlite_columns() -> None:
    if not str(engine.url).startswith("sqlite"):
        return
    with engine.begin() as conn:
        cols = {row[1] for row in conn.execute(text("PRAGMA table_info(vulnerabilities)")).fetchall()}
        if "cvss_source" not in cols:
            conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN cvss_source VARCHAR(128)"))
        if "cvss_type" not in cols:
            conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN cvss_type VARCHAR(32)"))
        if "ghsa_ids" not in cols:
            conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN ghsa_ids TEXT"))
        if "source_observations" not in cols:
            conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN source_observations TEXT"))
    with engine.begin() as conn:
        cols = {row[1] for row in conn.execute(text("PRAGMA table_info(news_articles)")).fetchall()}
        if "image_url" not in cols:
            conn.execute(text("ALTER TABLE news_articles ADD COLUMN image_url VARCHAR(2000)"))
        asset_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(assets)")).fetchall()}
        if "owner_username" not in asset_cols:
            conn.execute(text("ALTER TABLE assets ADD COLUMN owner_username VARCHAR(255) NOT NULL DEFAULT ''"))
        if settings.ADMIN_USERNAME:
            conn.execute(
                text("UPDATE assets SET owner_username = :username WHERE owner_username = ''"),
                {"username": settings.ADMIN_USERNAME},
            )
        assistant_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(chat_messages)")).fetchall()}
        if "generation_mode" not in assistant_cols:
            conn.execute(text("ALTER TABLE chat_messages ADD COLUMN generation_mode VARCHAR(32)"))


_ensure_sqlite_columns()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    start_scheduler()
    try:
        yield
    finally:
        await stop_scheduler()


app = FastAPI(
    title=settings.APP_NAME,
    description="Real-Time Vulnerability Intelligence & Prioritization Platform",
    version=settings.APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(indicators_router)
app.include_router(dashboard_router)
app.include_router(vulnerabilities_router)
app.include_router(sync_router)
app.include_router(news_router)
app.include_router(assistant_router)
app.include_router(assets_router)
app.include_router(admin_router)


@app.get("/")
def root():
    return {
        "message": "SentinelSOC API is running",
        "version": settings.APP_VERSION,
    }


@app.get("/api/health")
def health_check(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {
        "status": "healthy",
        "database": "connected",
        "version": settings.APP_VERSION,
    }
