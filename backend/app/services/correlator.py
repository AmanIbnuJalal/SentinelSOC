import json
from datetime import datetime, timezone
from typing import Iterable

from sqlalchemy.orm import Session

from app.models.vulnerability import SyncStatus, Vulnerability


def merge_source_tags(existing_json: str | None, new_source: str) -> str:
    sources: list[str] = []
    if existing_json:
        try:
            parsed = json.loads(existing_json)
            if isinstance(parsed, list):
                sources = [str(s) for s in parsed]
        except (json.JSONDecodeError, TypeError):
            sources = []
    if new_source not in sources:
        sources.append(new_source)
    return json.dumps(sources)


def parse_source_tags(existing_json: str | None) -> list[str]:
    if not existing_json:
        return []
    try:
        parsed = json.loads(existing_json)
        if isinstance(parsed, list):
            return [str(s) for s in parsed]
    except (json.JSONDecodeError, TypeError):
        pass
    return []


def summarize_unique(values: Iterable[str], max_items: int = 8, max_len: int = 480) -> str | None:
    seen: list[str] = []
    seen_lower: set[str] = set()
    for val in values:
        cleaned = (val or "").strip()
        if not cleaned or cleaned.lower() in {"n/a", "na", "-", "unknown", "*"}:
            continue
        key = cleaned.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            seen.append(cleaned)
        if len(seen) >= max_items:
            break
    if not seen:
        return None
    joined = ", ".join(seen)
    return joined[:max_len]


def get_or_create_sync_status(db: Session, source_name: str) -> SyncStatus:
    record = db.query(SyncStatus).filter(SyncStatus.source_name == source_name).first()
    if record is None:
        record = SyncStatus(source_name=source_name, status="idle", records_processed=0)
        db.add(record)
        db.commit()
        db.refresh(record)
    return record


def mark_sync_started(db: Session, source_name: str) -> SyncStatus:
    record = get_or_create_sync_status(db, source_name)
    record.status = "syncing"
    record.last_started_at = datetime.now(timezone.utc)
    record.error_message = None
    db.commit()
    db.refresh(record)
    return record


def mark_sync_success(
    db: Session,
    source_name: str,
    *,
    records_processed: int,
    total_records_source: int | None = None,
    last_cursor: str | None = None,
    next_scheduled_at: datetime | None = None,
) -> SyncStatus:
    record = get_or_create_sync_status(db, source_name)
    record.status = "operational"
    record.last_success_at = datetime.now(timezone.utc)
    record.records_processed = records_processed
    if total_records_source is not None:
        record.total_records_source = total_records_source
    if last_cursor is not None:
        record.last_cursor = last_cursor
    if next_scheduled_at is not None:
        record.next_scheduled_at = next_scheduled_at
    record.error_message = None
    db.commit()
    db.refresh(record)
    return record


def mark_sync_error(
    db: Session,
    source_name: str,
    error_message: str,
    *,
    next_scheduled_at: datetime | None = None,
) -> SyncStatus:
    record = get_or_create_sync_status(db, source_name)
    record.status = "error"
    record.error_message = error_message[:2000]
    if next_scheduled_at is not None:
        record.next_scheduled_at = next_scheduled_at
    db.commit()
    db.refresh(record)
    return record


def get_or_create_vulnerability(db: Session, cve_id: str) -> Vulnerability:
    normalized_cve = cve_id.strip().upper()
    vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == normalized_cve).first()
    if vuln is None:
        vuln = Vulnerability(cve_id=normalized_cve)
        db.add(vuln)
        db.flush()
    return vuln
