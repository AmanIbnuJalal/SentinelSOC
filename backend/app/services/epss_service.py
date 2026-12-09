import asyncio
import logging
from datetime import date, datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models.vulnerability import Vulnerability
from app.models.epss_snapshot import EpssSnapshot
from app.services.correlator import (
    mark_sync_error,
    mark_sync_started,
    mark_sync_success,
    merge_source_tags,
)
from app.services.http_client import fetch_json_with_retry
from app.services.prioritizer import apply_priority_to_vulnerability, get_thresholds

logger = logging.getLogger("sentinelsoc.epss")


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


async def _fetch_epss_batch(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    cve_batch: list[str],
) -> list[dict[str, Any]]:
    async with semaphore:
        payload = await fetch_json_with_retry(
            client,
            settings.EPSS_API_URL,
            params={"cve": ",".join(cve_batch)},
            max_retries=settings.MAX_RETRIES,
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
        return payload.get("data") or []


async def sync_first_epss(db: Session, *, only_missing_or_stale: bool = False) -> dict[str, Any]:
    """
    Fetch real EPSS scores, percentiles, and score dates from FIRST EPSS API
    for CVEs stored in the local database. Never generates or estimates fake scores.
    """
    source_name = "FIRST_EPSS"
    mark_sync_started(db, source_name)
    now_utc = datetime.now(timezone.utc)
    next_run = now_utc + timedelta(hours=settings.EPSS_SYNC_INTERVAL_HOURS)

    try:
        query = db.query(Vulnerability.cve_id)
        if only_missing_or_stale:
            stale_cutoff = now_utc - timedelta(hours=settings.EPSS_SYNC_INTERVAL_HOURS)
            query = query.filter(
                (Vulnerability.epss_updated_at.is_(None))
                | (Vulnerability.epss_updated_at < stale_cutoff)
            )
        cve_ids = [row[0] for row in query.all()]

        if not cve_ids:
            mark_sync_success(
                db,
                source_name,
                records_processed=0,
                total_records_source=0,
                next_scheduled_at=next_run,
            )
            return {"source": source_name, "status": "operational", "records_processed": 0}

        batch_size = 75
        batches = [cve_ids[i : i + batch_size] for i in range(0, len(cve_ids), batch_size)]
        semaphore = asyncio.Semaphore(4)

        all_epss_records: list[dict[str, Any]] = []
        async with httpx.AsyncClient() as client:
            tasks = [_fetch_epss_batch(client, semaphore, batch) for batch in batches]
            results = await asyncio.gather(*tasks, return_exceptions=False)
            for batch_data in results:
                all_epss_records.extend(batch_data)

        epss_map: dict[str, dict[str, Any]] = {}
        latest_score_date: str | None = None
        for item in all_epss_records:
            cve_id = (item.get("cve") or "").strip().upper()
            if not cve_id:
                continue
            epss_map[cve_id] = item
            if item.get("date") and (latest_score_date is None or item["date"] > latest_score_date):
                latest_score_date = item["date"]

        thresholds = get_thresholds(db)
        matched_ids = list(epss_map.keys())
        updated_count = 0

        for idx in range(0, len(matched_ids), 500):
            chunk = matched_ids[idx : idx + 500]
            rows = db.query(Vulnerability).filter(Vulnerability.cve_id.in_(chunk)).all()
            for vuln in rows:
                item = epss_map.get(vuln.cve_id)
                if not item:
                    continue
                try:
                    epss_val = float(item["epss"]) if item.get("epss") is not None else None
                    pct_val = (
                        float(item["percentile"]) if item.get("percentile") is not None else None
                    )
                except (TypeError, ValueError):
                    continue

                vuln.epss_score = epss_val
                vuln.epss_percentile = pct_val
                vuln.epss_date = _parse_date(item.get("date"))
                vuln.epss_updated_at = now_utc
                vuln.has_epss = epss_val is not None
                score_date = _parse_date(item.get("date"))
                if epss_val is not None and score_date is not None:
                    snapshot = db.query(EpssSnapshot).filter(
                        EpssSnapshot.vulnerability_id == vuln.id,
                        EpssSnapshot.score_date == score_date,
                    ).first()
                    if snapshot is None:
                        db.add(EpssSnapshot(
                            vulnerability_id=vuln.id,
                            score_date=score_date,
                            epss_score=epss_val,
                            epss_percentile=pct_val,
                        ))
                if epss_val is not None:
                    vuln.sources_present = merge_source_tags(vuln.sources_present, "FIRST_EPSS")
                apply_priority_to_vulnerability(vuln, thresholds)
                updated_count += 1
            db.commit()

        mark_sync_success(
            db,
            source_name,
            records_processed=updated_count,
            total_records_source=len(cve_ids),
            last_cursor=latest_score_date,
            next_scheduled_at=next_run,
        )
        logger.info("FIRST EPSS sync completed: %s CVEs updated.", updated_count)
        return {
            "source": source_name,
            "status": "operational",
            "records_processed": updated_count,
            "score_date": latest_score_date,
        }
    except Exception as exc:
        db.rollback()
        logger.exception("FIRST EPSS sync failed: %s", exc)
        mark_sync_error(db, source_name, str(exc), next_scheduled_at=next_run)
        raise


async def fetch_single_cve_epss(db: Session, vuln: Vulnerability) -> Vulnerability:
    async with httpx.AsyncClient() as client:
        payload = await fetch_json_with_retry(
            client,
            settings.EPSS_API_URL,
            params={"cve": vuln.cve_id},
            max_retries=2,
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
    data = payload.get("data") or []
    if data:
        item = data[0]
        thresholds = get_thresholds(db)
        if item.get("epss") is not None:
            vuln.epss_score = float(item["epss"])
            vuln.has_epss = True
            vuln.sources_present = merge_source_tags(vuln.sources_present, "FIRST_EPSS")
        if item.get("percentile") is not None:
            vuln.epss_percentile = float(item["percentile"])
        vuln.epss_date = _parse_date(item.get("date"))
        vuln.epss_updated_at = datetime.now(timezone.utc)
        apply_priority_to_vulnerability(vuln, thresholds)
        db.commit()
        db.refresh(vuln)
    return vuln
