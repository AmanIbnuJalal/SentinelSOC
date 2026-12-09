import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.vulnerability import SyncStatus, Vulnerability
from app.schemas.vulnerability import (
    AffectedProductSchema,
    CvssVersionInfo,
    CweSchema,
    ReferenceSchema,
    SyncOverviewResponse,
    SyncSourceStatusResponse,
    VulnerabilityDetailResponse,
    VulnerabilityListItem,
)
from app.services.correlator import get_or_create_sync_status, parse_source_tags
from app.services.sync_manager import SOURCE_METADATA, is_sync_running


def _safe_json_dict(raw: str | None) -> dict:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _safe_json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except (json.JSONDecodeError, TypeError):
        return []


def serialize_vuln_list_item(vuln: Vulnerability) -> VulnerabilityListItem:
    epss_pct = round(vuln.epss_score * 100, 2) if vuln.epss_score is not None else None
    pct_pct = round(vuln.epss_percentile * 100, 2) if vuln.epss_percentile is not None else None

    return VulnerabilityListItem(
        cve_id=vuln.cve_id,
        title=vuln.title,
        description=vuln.description,
        vuln_status=vuln.vuln_status,
        published_date=vuln.published_date,
        last_modified_date=vuln.last_modified_date,
        cvss_score=vuln.cvss_score,
        cvss_severity=vuln.cvss_severity,
        cvss_version=vuln.cvss_version,
        cvss_source=vuln.cvss_source,
        cvss_type=vuln.cvss_type,
        cvss_vector=vuln.cvss_vector,
        epss_score=vuln.epss_score,
        epss_percentage=epss_pct,
        epss_percentile=vuln.epss_percentile,
        epss_percentile_percentage=pct_pct,
        epss_date=vuln.epss_date,
        is_kev=bool(vuln.is_kev),
        kev_date_added=vuln.kev_date_added,
        kev_due_date=vuln.kev_due_date,
        kev_ransomware_use=vuln.kev_ransomware_use,
        vendors_summary=vuln.vendors_summary,
        products_summary=vuln.products_summary,
        cwes_summary=vuln.cwes_summary,
        priority_level=vuln.priority_level,
        priority_label=vuln.priority_label,
        priority_rank=vuln.priority_rank,
        priority_reason=vuln.priority_reason,
        sources_present=parse_source_tags(vuln.sources_present),
    )


def serialize_vuln_detail(vuln: Vulnerability) -> VulnerabilityDetailResponse:
    base = serialize_vuln_list_item(vuln)

    v31 = None
    if vuln.cvss_v31_score is not None:
        v31 = CvssVersionInfo(
            version="3.1",
            score=vuln.cvss_v31_score,
            severity=vuln.cvss_v31_severity or "Unknown",
            vector=vuln.cvss_v31_vector,
            metrics=_safe_json_dict(vuln.cvss_v31_metrics),
        )

    v40 = None
    if vuln.cvss_v40_score is not None:
        v40 = CvssVersionInfo(
            version="4.0",
            score=vuln.cvss_v40_score,
            severity=vuln.cvss_v40_severity or "Unknown",
            vector=vuln.cvss_v40_vector,
            metrics=_safe_json_dict(vuln.cvss_v40_metrics),
        )

    refs = [
        ReferenceSchema(
            url=r.url,
            source_name=r.source_name,
            tags=_safe_json_list(r.tags),
        )
        for r in vuln.references
    ]

    source_links = {
        "nvd": f"https://nvd.nist.gov/vuln/detail/{vuln.cve_id}",
        "epss": f"https://api.first.org/data/v1/epss?cve={vuln.cve_id}",
        "cisa_kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    }

    return VulnerabilityDetailResponse(
        **base.model_dump(),
        cvss_attack_metrics=_safe_json_dict(vuln.cvss_attack_metrics),
        cvss_v31=v31,
        cvss_v40=v40,
        kev_required_action=vuln.kev_required_action,
        kev_vulnerability_name=vuln.kev_vulnerability_name,
        kev_notes=vuln.kev_notes,
        priority_breakdown=_safe_json_dict(vuln.priority_breakdown),
        affected_products=[AffectedProductSchema.model_validate(ap) for ap in vuln.affected_products],
        references=refs,
        cwes=[CweSchema.model_validate(c) for c in vuln.cwes],
        source_links=source_links,
        updated_at=vuln.updated_at,
    )


def build_sync_overview(db: Session) -> SyncOverviewResponse:
    order = ["NVD", "FIRST_EPSS", "CISA_KEV", "GITHUB_ADVISORIES"]
    sources_out: list[SyncSourceStatusResponse] = []
    latest_success: datetime | None = None
    has_errors = False

    for src in order:
        rec: SyncStatus = get_or_create_sync_status(db, src)
        meta = SOURCE_METADATA[src]
        if rec.status == "error":
            has_errors = True
        if rec.last_success_at:
            dt = rec.last_success_at
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if latest_success is None or dt > latest_success:
                latest_success = dt

        feed_health = (
            "error"
            if rec.status == "error"
            else "syncing"
            if rec.status == "syncing"
            else "healthy"
            if rec.status == "operational" and rec.last_success_at is not None
            else "unknown"
        )

        sources_out.append(
            SyncSourceStatusResponse(
                source_name=src,
                display_name=meta["display_name"],
                status=rec.status,
                feed_health=feed_health,
                last_started_at=rec.last_started_at,
                last_attempt_at=rec.last_started_at,
                last_success_at=rec.last_success_at,
                records_processed=rec.records_processed,
                total_records_source=rec.total_records_source,
                error_message=rec.error_message,
                next_scheduled_at=rec.next_scheduled_at,
                schedule_description=meta["schedule_description"],
                source_url=meta["source_url"],
            )
        )

    return SyncOverviewResponse(
        is_syncing=is_sync_running(),
        last_updated_at=latest_success,
        has_errors=has_errors,
        sources=sources_out,
    )
