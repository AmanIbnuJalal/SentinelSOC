import logging
from datetime import date, datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models.vulnerability import (
    AffectedProduct,
    Vulnerability,
    VulnerabilityCwe,
)
from app.services.correlator import (
    mark_sync_error,
    mark_sync_started,
    mark_sync_success,
    merge_source_tags,
    summarize_unique,
)
from app.services.http_client import fetch_json_with_retry
from app.services.prioritizer import apply_priority_to_vulnerability, get_thresholds

logger = logging.getLogger("sentinelsoc.kev")


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


async def sync_cisa_kev(db: Session) -> dict[str, Any]:
    """
    Fetch the official CISA Known Exploited Vulnerabilities (KEV) catalog
    and upsert records into the correlated vulnerabilities table.
    """
    source_name = "CISA_KEV"
    mark_sync_started(db, source_name)
    next_run = datetime.now(timezone.utc) + timedelta(hours=settings.KEV_SYNC_INTERVAL_HOURS)

    try:
        async with httpx.AsyncClient() as client:
            payload = await fetch_json_with_retry(
                client,
                settings.CISA_KEV_URL,
                max_retries=settings.MAX_RETRIES,
                timeout=settings.REQUEST_TIMEOUT_SECONDS,
            )

        entries = payload.get("vulnerabilities", [])
        if not isinstance(entries, list):
            raise ValueError("Unexpected CISA KEV JSON format: 'vulnerabilities' is not a list")

        thresholds = get_thresholds(db)
        kev_cve_ids: set[str] = set()
        deduped_entries: dict[str, dict[str, Any]] = {}
        for item in entries:
            cve_id = (item.get("cveID") or "").strip().upper()
            if cve_id.startswith("CVE-"):
                deduped_entries[cve_id] = item
                kev_cve_ids.add(cve_id)

        # Preload existing matching CVEs in chunks
        existing_map: dict[str, Vulnerability] = {}
        cve_list = list(kev_cve_ids)
        for idx in range(0, len(cve_list), 500):
            chunk = cve_list[idx : idx + 500]
            rows = db.query(Vulnerability).filter(Vulnerability.cve_id.in_(chunk)).all()
            for row in rows:
                existing_map[row.cve_id] = row

        processed = 0
        for cve_id, item in deduped_entries.items():
            vuln = existing_map.get(cve_id)
            if vuln is None:
                vuln = Vulnerability(cve_id=cve_id)
                db.add(vuln)
                db.flush()
                existing_map[cve_id] = vuln

            vuln_name = (item.get("vulnerabilityName") or "").strip() or None
            short_desc = (item.get("shortDescription") or "").strip() or None
            vendor_proj = (item.get("vendorProject") or "").strip()
            product_name = (item.get("product") or "").strip()
            date_added = _parse_date(item.get("dateAdded"))
            due_date = _parse_date(item.get("dueDate"))
            required_action = (item.get("requiredAction") or "").strip() or None
            ransomware = (item.get("knownRansomwareCampaignUse") or "").strip() or None
            notes = (item.get("notes") or "").strip() or None

            vuln.is_kev = True
            vuln.kev_date_added = date_added
            vuln.kev_due_date = due_date
            vuln.kev_required_action = required_action
            vuln.kev_ransomware_use = ransomware
            vuln.kev_vulnerability_name = vuln_name
            vuln.kev_notes = notes

            if not vuln.title and vuln_name:
                vuln.title = vuln_name[:500]
            if not vuln.description and short_desc:
                vuln.description = short_desc
            if not vuln.published_date and date_added:
                vuln.published_date = datetime(
                    date_added.year, date_added.month, date_added.day, tzinfo=timezone.utc
                )

            vuln.sources_present = merge_source_tags(vuln.sources_present, "CISA_KEV")

            # Merge KEV vendor/product if not already present
            if vendor_proj or product_name:
                v_clean = vendor_proj or "Unknown"
                p_clean = product_name or "Unknown"
                existing_vp = {
                    (ap.vendor.lower(), ap.product.lower()) for ap in vuln.affected_products
                }
                if (v_clean.lower(), p_clean.lower()) not in existing_vp:
                    vuln.affected_products.append(
                        AffectedProduct(
                            vendor=v_clean[:255],
                            product=p_clean[:255],
                            source="CISA_KEV",
                        )
                    )
                vuln.vendors_summary = summarize_unique(
                    [ap.vendor for ap in vuln.affected_products]
                )
                vuln.products_summary = summarize_unique(
                    [ap.product for ap in vuln.affected_products]
                )

            # Merge CWEs from KEV if provided
            kev_cwes = item.get("cwes") or []
            if isinstance(kev_cwes, list) and kev_cwes:
                existing_cwes = {c.cwe_id.upper() for c in vuln.cwes}
                for cwe_val in kev_cwes:
                    cwe_str = str(cwe_val).strip().upper()
                    if cwe_str and cwe_str not in existing_cwes:
                        vuln.cwes.append(
                            VulnerabilityCwe(cwe_id=cwe_str, source="CISA_KEV")
                        )
                        existing_cwes.add(cwe_str)
                vuln.cwes_summary = summarize_unique([c.cwe_id for c in vuln.cwes], max_items=6)

            apply_priority_to_vulnerability(vuln, thresholds)
            processed += 1

        # Clear KEV flag for any CVE no longer in the catalog
        existing_kev_rows = db.query(Vulnerability).filter(Vulnerability.is_kev.is_(True)).all()
        for row in existing_kev_rows:
            if row.cve_id not in kev_cve_ids:
                row.is_kev = False
                apply_priority_to_vulnerability(row, thresholds)

        db.commit()
        mark_sync_success(
            db,
            source_name,
            records_processed=processed,
            total_records_source=len(kev_cve_ids),
            last_cursor=payload.get("catalogVersion") or payload.get("dateReleased"),
            next_scheduled_at=next_run,
        )
        logger.info("CISA KEV sync completed: %s vulnerabilities processed.", processed)
        return {
            "source": source_name,
            "status": "operational",
            "records_processed": processed,
            "catalog_version": payload.get("catalogVersion"),
        }
    except Exception as exc:
        db.rollback()
        logger.exception("CISA KEV sync failed: %s", exc)
        mark_sync_error(db, source_name, str(exc), next_scheduled_at=next_run)
        raise
