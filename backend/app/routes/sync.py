from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.vulnerability import (
    PrioritizationConfigSchema,
    PrioritizationConfigUpdate,
    SyncOverviewResponse,
    SyncTriggerRequest,
)
from app.services.prioritizer import (
    get_or_create_prioritization_config,
    recalculate_all_priorities,
)
from app.services.serializer import build_sync_overview
from app.services.sync_manager import is_sync_running, trigger_background_sync
from app.services.auth_service import require_admin

router = APIRouter(prefix="/api", tags=["Sync & Configuration"])


@router.get("/sync/status", response_model=SyncOverviewResponse)
def get_sync_status(db: Session = Depends(get_db)):
    return build_sync_overview(db)


@router.post("/sync/trigger")
async def trigger_sync(
    payload: SyncTriggerRequest | None = None,
    _admin: dict = Depends(require_admin),
):
    source = payload.source if payload else "all"
    allowed = {"all", "nvd", "epss", "kev", "cisa_kev", "first_epss", "github"}
    if source.strip().lower() not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid source '{source}'. Must be one of: all, nvd, epss, kev.",
        )

    started = trigger_background_sync(source)
    return {
        "accepted": started,
        "is_syncing": is_sync_running() or started,
        "source": source,
        "message": (
            f"Background synchronization started for '{source}'."
            if started
            else "A synchronization job is already running."
        ),
    }


@router.get("/config/prioritization", response_model=PrioritizationConfigSchema)
def get_prioritization_config(db: Session = Depends(get_db)):
    cfg = get_or_create_prioritization_config(db)
    return PrioritizationConfigSchema.model_validate(cfg)


@router.put("/config/prioritization", response_model=dict)
def update_prioritization_config(
    payload: PrioritizationConfigUpdate,
    db: Session = Depends(get_db),
):
    cfg = get_or_create_prioritization_config(db)
    cfg.p1_epss_min = payload.p1_epss_min
    cfg.p1_cvss_min = payload.p1_cvss_min
    cfg.p1_cvss_epss_min = payload.p1_cvss_epss_min
    cfg.p2_cvss_min = payload.p2_cvss_min
    cfg.p2_epss_min = payload.p2_epss_min
    db.commit()
    db.refresh(cfg)

    recalculated = recalculate_all_priorities(db)
    return {
        "config": PrioritizationConfigSchema.model_validate(cfg),
        "recalculated_count": recalculated,
    }
