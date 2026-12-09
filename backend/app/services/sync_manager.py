import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from app.config import settings
from app.database import SessionLocal
from app.models.vulnerability import SyncStatus, Vulnerability
from app.services.correlator import get_or_create_sync_status
from app.services.epss_service import sync_first_epss
from app.services.kev_service import sync_cisa_kev
from app.services.nvd_service import sync_nvd
from app.services.github_advisories_service import sync_github_advisories

logger = logging.getLogger("sentinelsoc.sync")

_sync_lock = asyncio.Lock()
_scheduler_task: asyncio.Task | None = None
_active_sync_task: asyncio.Task | None = None

SOURCE_METADATA = {
    "GITHUB_ADVISORIES": {
        "display_name": "GitHub Security Advisories",
        "schedule_description": "Incremental (24h)",
        "source_url": "https://github.com/advisories",
    },
    "CISA_KEV": {
        "display_name": "CISA KEV",
        "schedule_description": f"Daily ({settings.KEV_SYNC_INTERVAL_HOURS}h)",
        "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    },
    "NVD": {
        "display_name": "NVD / NIST",
        "schedule_description": f"Incremental every {settings.NVD_SYNC_INTERVAL_MINUTES} min",
        "source_url": "https://nvd.nist.gov/vuln",
    },
    "FIRST_EPSS": {
        "display_name": "FIRST EPSS",
        "schedule_description": f"Daily ({settings.EPSS_SYNC_INTERVAL_HOURS}h)",
        "source_url": "https://www.first.org/epss/",
    },
}


def ensure_sync_rows_exist() -> None:
    db = SessionLocal()
    try:
        for src in ("NVD", "FIRST_EPSS", "CISA_KEV", "GITHUB_ADVISORIES"):
            get_or_create_sync_status(db, src)
    finally:
        db.close()


def is_sync_running() -> bool:
    return _sync_lock.locked()


async def run_sync_pipeline(source: str = "all") -> dict[str, Any]:
    """
    Execute synchronization in order: CISA KEV -> NVD -> FIRST EPSS.
    Each stage commits independently and failures in one source do not wipe
    previously stored data or block other sources.
    """
    normalized = source.strip().lower()
    if _sync_lock.locked():
        return {"started": False, "message": "Synchronization is already in progress."}

    async with _sync_lock:
        results: dict[str, Any] = {}
        db = SessionLocal()
        try:
            is_empty_db = db.query(Vulnerability.id).first() is None

            if normalized in ("all", "kev", "cisa_kev"):
                try:
                    results["CISA_KEV"] = await sync_cisa_kev(db)
                except Exception as exc:
                    results["CISA_KEV"] = {"status": "error", "error": str(exc)}

            if normalized in ("all", "nvd"):
                try:
                    # Enrich KEV CVEs from NVD on initial sync or explicit NVD/all sync
                    nvd_rec = get_or_create_sync_status(db, "NVD")
                    need_kev_enrichment = is_empty_db or nvd_rec.last_success_at is None or normalized == "nvd"
                    results["NVD"] = await sync_nvd(
                        db, include_kev_enrichment=need_kev_enrichment
                    )
                except Exception as exc:
                    results["NVD"] = {"status": "error", "error": str(exc)}

            if normalized in ("all", "epss", "first_epss"):
                try:
                    results["FIRST_EPSS"] = await sync_first_epss(db)
                except Exception as exc:
                    results["FIRST_EPSS"] = {"status": "error", "error": str(exc)}

            if normalized in ("all", "github"):
                try:
                    results["GITHUB_ADVISORIES"] = await sync_github_advisories(db)
                except Exception as exc:
                    results["GITHUB_ADVISORIES"] = {"status": "error", "error": str(exc)}

            return {"started": True, "results": results}
        finally:
            db.close()


def trigger_background_sync(source: str = "all") -> bool:
    """
    Launch synchronization in the background without blocking HTTP handlers.
    """
    global _active_sync_task
    if _sync_lock.locked() or (_active_sync_task and not _active_sync_task.done()):
        return False

    _active_sync_task = asyncio.create_task(run_sync_pipeline(source))
    return True


def _is_due(record: SyncStatus, interval: timedelta) -> bool:
    if record.last_success_at is None:
        return True
    last_dt = record.last_success_at
    if last_dt.tzinfo is None:
        last_dt = last_dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - last_dt >= interval


async def _scheduler_loop() -> None:
    # Run initial check shortly after startup so server binds immediately
    await asyncio.sleep(1.5)
    while True:
        try:
            db = SessionLocal()
            try:
                kev_rec = get_or_create_sync_status(db, "CISA_KEV")
                nvd_rec = get_or_create_sync_status(db, "NVD")
                epss_rec = get_or_create_sync_status(db, "FIRST_EPSS")
                github_rec = get_or_create_sync_status(db, "GITHUB_ADVISORIES")
                db_empty = db.query(Vulnerability.id).first() is None

                kev_due = _is_due(kev_rec, timedelta(hours=settings.KEV_SYNC_INTERVAL_HOURS))
                nvd_due = _is_due(nvd_rec, timedelta(minutes=settings.NVD_SYNC_INTERVAL_MINUTES))
                epss_due = _is_due(epss_rec, timedelta(hours=settings.EPSS_SYNC_INTERVAL_HOURS))
                github_due = _is_due(github_rec, timedelta(hours=24))
            finally:
                db.close()

            if db_empty or (kev_due and nvd_due and epss_due and github_due):
                await run_sync_pipeline("all")
            else:
                if kev_due:
                    await run_sync_pipeline("kev")
                if nvd_due:
                    await run_sync_pipeline("nvd")
                if epss_due:
                    await run_sync_pipeline("epss")
                if github_due:
                    await run_sync_pipeline("github")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Scheduler iteration error: %s", exc)

        # Wake up every 5 minutes to check due schedules
        await asyncio.sleep(300)


def start_scheduler() -> None:
    global _scheduler_task
    ensure_sync_rows_exist()
    if settings.AUTO_SYNC_ON_STARTUP and (_scheduler_task is None or _scheduler_task.done()):
        _scheduler_task = asyncio.create_task(_scheduler_loop())


async def stop_scheduler() -> None:
    global _scheduler_task, _active_sync_task
    for task in (_scheduler_task, _active_sync_task):
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
    _scheduler_task = None
    _active_sync_task = None
