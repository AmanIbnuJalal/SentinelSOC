import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models.vulnerability import (
    AffectedProduct,
    Vulnerability,
    VulnerabilityCwe,
    VulnerabilityReference,
)
from app.services.correlator import (
    get_or_create_sync_status,
    mark_sync_error,
    mark_sync_started,
    mark_sync_success,
    merge_source_tags,
    summarize_unique,
)
from app.services.http_client import fetch_json_with_retry
from app.services.prioritizer import apply_priority_to_vulnerability, get_thresholds

logger = logging.getLogger("sentinelsoc.nvd")


def _nvd_headers() -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if settings.NVD_API_KEY:
        headers["apiKey"] = settings.NVD_API_KEY
    return headers


def _nvd_delay_seconds() -> float:
    # NVD rate limits: 50 req / 30s with API key; 5 req / 30s without key
    return 0.7 if settings.NVD_API_KEY else 6.2


def _format_nvd_dt(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_nvd_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        cleaned = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _normalize_severity(raw_sev: str | None) -> str | None:
    if not raw_sev:
        return None
    mapping = {
        "CRITICAL": "Critical",
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
        "NONE": "Low",
    }
    return mapping.get(raw_sev.strip().upper(), raw_sev.strip().title())


def _pick_metric_entry(entries: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    if not entries or not isinstance(entries, list):
        return None
    for item in entries:
        if (item.get("type") or "").lower() == "primary":
            return item
    return entries[0]


def _extract_cvss_v3x(metric_entry: dict[str, Any] | None, version_label: str) -> dict[str, Any] | None:
    if not metric_entry:
        return None
    data = metric_entry.get("cvssData") or {}
    base_score = data.get("baseScore")
    if base_score is None:
        return None
    severity = _normalize_severity(data.get("baseSeverity"))
    metrics = {
        "attackVector": data.get("attackVector"),
        "attackComplexity": data.get("attackComplexity"),
        "privilegesRequired": data.get("privilegesRequired"),
        "userInteraction": data.get("userInteraction"),
        "scope": data.get("scope"),
        "confidentialityImpact": data.get("confidentialityImpact"),
        "integrityImpact": data.get("integrityImpact"),
        "availabilityImpact": data.get("availabilityImpact"),
        "exploitabilityScore": metric_entry.get("exploitabilityScore"),
        "impactScore": metric_entry.get("impactScore"),
        "source": metric_entry.get("source"),
        "type": metric_entry.get("type"),
    }
    return {
        "version": data.get("version") or version_label,
        "score": float(base_score),
        "severity": severity or "Unknown",
        "vector": data.get("vectorString"),
        "is_primary": (metric_entry.get("type") or "").lower() == "primary",
        "metrics": {k: v for k, v in metrics.items() if v is not None},
    }


def _extract_cvss_v40(metric_entry: dict[str, Any] | None) -> dict[str, Any] | None:
    if not metric_entry:
        return None
    data = metric_entry.get("cvssData") or {}
    base_score = data.get("baseScore")
    if base_score is None:
        return None
    severity = _normalize_severity(data.get("baseSeverity"))
    metrics = {
        "attackVector": data.get("attackVector"),
        "attackComplexity": data.get("attackComplexity"),
        "attackRequirements": data.get("attackRequirements"),
        "privilegesRequired": data.get("privilegesRequired"),
        "userInteraction": data.get("userInteraction"),
        "vulnConfidentialityImpact": data.get("vulnConfidentialityImpact"),
        "vulnIntegrityImpact": data.get("vulnIntegrityImpact"),
        "vulnAvailabilityImpact": data.get("vulnAvailabilityImpact"),
        "subConfidentialityImpact": data.get("subConfidentialityImpact"),
        "subIntegrityImpact": data.get("subIntegrityImpact"),
        "subAvailabilityImpact": data.get("subAvailabilityImpact"),
        "exploitMaturity": data.get("exploitMaturity"),
        "source": metric_entry.get("source"),
        "type": metric_entry.get("type"),
    }
    return {
        "version": data.get("version") or "4.0",
        "score": float(base_score),
        "severity": severity or "Unknown",
        "vector": data.get("vectorString"),
        "is_primary": (metric_entry.get("type") or "").lower() == "primary",
        "metrics": {k: v for k, v in metrics.items() if v is not None},
    }


def _humanize_cpe_part(raw: str) -> str:
    cleaned = raw.replace("\\", "").replace("_", " ").strip()
    if not cleaned:
        return ""
    if cleaned.islower():
        return cleaned.title()
    return cleaned


def _extract_products(cve: dict[str, Any]) -> list[tuple[str, str, str | None]]:
    found: list[tuple[str, str, str | None]] = []
    seen: set[tuple[str, str]] = set()

    def _add(vendor: str, product: str, cpe_uri: str | None = None) -> None:
        v = vendor.strip()
        p = product.strip()
        if not v or not p:
            return
        if v.lower() in {"n/a", "*", "-"} or p.lower() in {"n/a", "*", "-"}:
            return
        key = (v.lower(), p.lower())
        if key not in seen:
            seen.add(key)
            found.append((v[:255], p[:255], cpe_uri[:500] if cpe_uri else None))

    # 1. CPE configurations
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria") or ""
                parts = criteria.split(":")
                if len(parts) >= 5 and parts[0] == "cpe" and parts[1] == "2.3":
                    vendor = _humanize_cpe_part(parts[3])
                    product = _humanize_cpe_part(parts[4])
                    _add(vendor, product, criteria)
                    if len(found) >= 25:
                        return found

    # 2. Affected array (newer NVD 2.0 / CVE 5.0 field)
    for aff_block in cve.get("affected") or []:
        for item in aff_block.get("affectedData") or []:
            vendor = (item.get("vendor") or "").strip()
            product = (item.get("product") or "").strip()
            _add(vendor, product, None)
            if len(found) >= 25:
                return found

    return found


def _extract_description(cve: dict[str, Any]) -> str | None:
    descriptions = cve.get("descriptions") or []
    for desc in descriptions:
        if desc.get("lang") == "en" and desc.get("value"):
            return desc["value"].strip()
    for desc in descriptions:
        if desc.get("value"):
            return desc["value"].strip()
    return None


def _extract_cwes(cve: dict[str, Any]) -> list[tuple[str, str | None]]:
    cwes: list[tuple[str, str | None]] = []
    seen: set[str] = set()
    for weakness in cve.get("weaknesses") or []:
        source = weakness.get("source")
        for desc in weakness.get("description") or []:
            val = (desc.get("value") or "").strip()
            if val and val.upper() not in seen:
                seen.add(val.upper())
                cwes.append((val[:64], source[:64] if source else None))
    return cwes


def _extract_references(cve: dict[str, Any]) -> list[tuple[str, str | None, list[str]]]:
    refs: list[tuple[str, str | None, list[str]]] = []
    seen: set[str] = set()
    for ref in cve.get("references") or []:
        url = (ref.get("url") or "").strip()
        if url and url not in seen:
            seen.add(url)
            tags = [str(t) for t in (ref.get("tags") or [])]
            src = (ref.get("source") or "").strip() or None
            refs.append((url[:1000], src[:255] if src else None, tags))
            if len(refs) >= 30:
                break
    return refs


def _upsert_nvd_page(db: Session, nvd_vulns: list[dict[str, Any]]) -> int:
    if not nvd_vulns:
        return 0

    thresholds = get_thresholds(db)
    cve_map: dict[str, dict[str, Any]] = {}
    for wrapper in nvd_vulns:
        cve = wrapper.get("cve") or {}
        cve_id = (cve.get("id") or "").strip().upper()
        if cve_id.startswith("CVE-"):
            cve_map[cve_id] = cve

    if not cve_map:
        return 0

    existing_map: dict[str, Vulnerability] = {}
    cve_ids = list(cve_map.keys())
    for idx in range(0, len(cve_ids), 500):
        chunk = cve_ids[idx : idx + 500]
        rows = db.query(Vulnerability).filter(Vulnerability.cve_id.in_(chunk)).all()
        for row in rows:
            existing_map[row.cve_id] = row

    processed = 0
    for cve_id, cve in cve_map.items():
        vuln = existing_map.get(cve_id)
        if vuln is None:
            vuln = Vulnerability(cve_id=cve_id)
            db.add(vuln)
            db.flush()
            existing_map[cve_id] = vuln

        description = _extract_description(cve)
        if description:
            vuln.description = description

        vuln.vuln_status = (cve.get("vulnStatus") or "").strip() or None
        pub_dt = _parse_nvd_dt(cve.get("published"))
        mod_dt = _parse_nvd_dt(cve.get("lastModified"))
        if pub_dt:
            vuln.published_date = pub_dt
        if mod_dt:
            vuln.last_modified_date = mod_dt

        # Parse CVSS metrics (v4.0, v3.1, v3.0)
        metrics = cve.get("metrics") or {}
        v40 = _extract_cvss_v40(_pick_metric_entry(metrics.get("cvssMetricV40")))
        v31 = _extract_cvss_v3x(_pick_metric_entry(metrics.get("cvssMetricV31")), "3.1")
        v30 = _extract_cvss_v3x(_pick_metric_entry(metrics.get("cvssMetricV30")), "3.0")

        if v40:
            vuln.cvss_v40_score = v40["score"]
            vuln.cvss_v40_severity = v40["severity"]
            vuln.cvss_v40_vector = v40["vector"]
            vuln.cvss_v40_metrics = json.dumps(v40["metrics"])
        else:
            vuln.cvss_v40_score = None
            vuln.cvss_v40_severity = None
            vuln.cvss_v40_vector = None
            vuln.cvss_v40_metrics = None

        if v31:
            vuln.cvss_v31_score = v31["score"]
            vuln.cvss_v31_severity = v31["severity"]
            vuln.cvss_v31_vector = v31["vector"]
            vuln.cvss_v31_metrics = json.dumps(v31["metrics"])
        else:
            vuln.cvss_v31_score = None
            vuln.cvss_v31_severity = None
            vuln.cvss_v31_vector = None
            vuln.cvss_v31_metrics = None

        # Choose primary CVSS without inventing missing values
        primary = None
        if v40 and v40["is_primary"]:
            primary = v40
        elif v31:
            primary = v31
        elif v40:
            primary = v40
        elif v30:
            primary = v30

        if primary:
            vuln.cvss_score = primary["score"]
            vuln.cvss_severity = primary["severity"]
            vuln.cvss_version = primary["version"]
            vuln.cvss_source = primary["metrics"].get("source")
            vuln.cvss_type = primary["metrics"].get("type")
            vuln.cvss_vector = primary["vector"]
            vuln.cvss_attack_metrics = json.dumps(primary["metrics"])
        else:
            vuln.cvss_score = None
            vuln.cvss_severity = None
            vuln.cvss_version = None
            vuln.cvss_source = None
            vuln.cvss_type = None
            vuln.cvss_vector = None
            vuln.cvss_attack_metrics = None

        # Products / Vendors
        nvd_products = _extract_products(cve)
        if nvd_products:
            # Preserve CISA_KEV entries while replacing NVD entries cleanly
            vuln.affected_products = [
                ap for ap in vuln.affected_products if ap.source != "NVD"
            ]
            existing_vp = {
                (ap.vendor.lower(), ap.product.lower()) for ap in vuln.affected_products
            }
            for vendor, product, cpe_uri in nvd_products:
                if (vendor.lower(), product.lower()) not in existing_vp:
                    vuln.affected_products.append(
                        AffectedProduct(
                            vendor=vendor,
                            product=product,
                            cpe_uri=cpe_uri,
                            source="NVD",
                        )
                    )
                    existing_vp.add((vendor.lower(), product.lower()))

        vuln.vendors_summary = summarize_unique([ap.vendor for ap in vuln.affected_products])
        vuln.products_summary = summarize_unique([ap.product for ap in vuln.affected_products])

        # Derive clean title if not already populated (e.g. from KEV vulnerabilityName)
        if not vuln.title:
            if vuln.vendors_summary and vuln.products_summary:
                first_v = vuln.vendors_summary.split(",")[0].strip()
                first_p = vuln.products_summary.split(",")[0].strip()
                if first_v.lower() in first_p.lower():
                    vuln.title = f"{first_p} Vulnerability"[:500]
                else:
                    vuln.title = f"{first_v} {first_p} Vulnerability"[:500]
            elif description:
                first_sentence = description.split(". ")[0].strip()
                vuln.title = first_sentence[:140] + ("..." if len(first_sentence) > 140 else "")

        # CWEs
        nvd_cwes = _extract_cwes(cve)
        if nvd_cwes:
            existing_cwes = {c.cwe_id.upper() for c in vuln.cwes}
            for cwe_id, cwe_src in nvd_cwes:
                if cwe_id.upper() not in existing_cwes:
                    vuln.cwes.append(VulnerabilityCwe(cwe_id=cwe_id, source=cwe_src or "NVD"))
                    existing_cwes.add(cwe_id.upper())
            vuln.cwes_summary = summarize_unique([c.cwe_id for c in vuln.cwes], max_items=6)

        # References
        nvd_refs = _extract_references(cve)
        if nvd_refs:
            existing_urls = {r.url for r in vuln.references}
            for url, src_name, tags in nvd_refs:
                if url not in existing_urls:
                    vuln.references.append(
                        VulnerabilityReference(
                            url=url,
                            source_name=src_name,
                            tags=json.dumps(tags),
                        )
                    )
                    existing_urls.add(url)

        vuln.has_nvd = True
        vuln.sources_present = merge_source_tags(vuln.sources_present, "NVD")
        apply_priority_to_vulnerability(vuln, thresholds)
        processed += 1

    db.commit()
    return processed


async def _fetch_nvd_paginated(
    db: Session,
    client: httpx.AsyncClient,
    base_params: dict[str, Any],
    max_pages: int = 10,
) -> int:
    start_index = 0
    results_per_page = settings.NVD_RESULTS_PER_PAGE
    total_processed = 0
    headers = _nvd_headers()
    delay = _nvd_delay_seconds()

    for page_num in range(max_pages):
        params = {
            **base_params,
            "startIndex": start_index,
            "resultsPerPage": results_per_page,
        }
        data = await fetch_json_with_retry(
            client,
            settings.NVD_API_URL,
            params=params,
            headers=headers,
            max_retries=settings.MAX_RETRIES,
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )

        vulns = data.get("vulnerabilities") or []
        total_results = int(data.get("totalResults") or 0)
        processed = _upsert_nvd_page(db, vulns)
        total_processed += processed

        start_index += len(vulns)
        if start_index >= total_results or not vulns:
            break

        if page_num + 1 < max_pages:
            await asyncio.sleep(delay)

    return total_processed


async def sync_nvd(db: Session, *, include_kev_enrichment: bool = True) -> dict[str, Any]:
    """
    Synchronize CVE intelligence from NIST NVD 2.0 API.
    Supports incremental synchronization via lastModStartDate/lastModEndDate
    and enriches all KEV CVEs via ?hasKev on initial or full sync.
    """
    source_name = "NVD"
    status_rec = get_or_create_sync_status(db, source_name)
    last_cursor = status_rec.last_cursor
    mark_sync_started(db, source_name)

    now_utc = datetime.now(timezone.utc)
    next_run = now_utc + timedelta(minutes=settings.NVD_SYNC_INTERVAL_MINUTES)

    try:
        total_processed = 0
        async with httpx.AsyncClient() as client:
            # 1. Enrich all KEV CVEs from NVD when initial sync or requested
            if include_kev_enrichment:
                kev_processed = await _fetch_nvd_paginated(
                    db,
                    client,
                    {"hasKev": ""},
                    max_pages=5,
                )
                total_processed += kev_processed
                await asyncio.sleep(_nvd_delay_seconds())

            # 2. Incremental window since last_cursor (or initial lookback window)
            if last_cursor:
                start_dt = _parse_nvd_dt(last_cursor) or (
                    now_utc - timedelta(days=settings.NVD_INITIAL_LOOKBACK_DAYS)
                )
                # Overlap by 5 minutes for safety against boundary clocks
                start_dt = start_dt - timedelta(minutes=5)
            else:
                start_dt = now_utc - timedelta(days=settings.NVD_INITIAL_LOOKBACK_DAYS)

            # NVD limits date windows to <= 120 days
            if (now_utc - start_dt).days > 115:
                start_dt = now_utc - timedelta(days=115)

            window_params = {
                "lastModStartDate": _format_nvd_dt(start_dt),
                "lastModEndDate": _format_nvd_dt(now_utc),
            }
            recent_processed = await _fetch_nvd_paginated(
                db,
                client,
                window_params,
                max_pages=6,
            )
            total_processed += recent_processed

        total_in_db = db.query(Vulnerability).filter(Vulnerability.has_nvd.is_(True)).count()
        mark_sync_success(
            db,
            source_name,
            records_processed=total_processed,
            total_records_source=total_in_db,
            last_cursor=_format_nvd_dt(now_utc),
            next_scheduled_at=next_run,
        )
        logger.info("NVD sync completed: %s records upserted.", total_processed)
        return {
            "source": source_name,
            "status": "operational",
            "records_processed": total_processed,
        }
    except Exception as exc:
        db.rollback()
        logger.exception("NVD sync failed: %s", exc)
        mark_sync_error(db, source_name, str(exc), next_scheduled_at=next_run)
        raise


async def fetch_single_cve_from_nvd(db: Session, cve_id: str) -> Vulnerability | None:
    """
    Fetch and upsert a single CVE from NVD API 2.0 on demand.
    """
    normalized = cve_id.strip().upper()
    async with httpx.AsyncClient() as client:
        data = await fetch_json_with_retry(
            client,
            settings.NVD_API_URL,
            params={"cveId": normalized},
            headers=_nvd_headers(),
            max_retries=2,
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return None
    _upsert_nvd_page(db, vulns)
    return db.query(Vulnerability).filter(Vulnerability.cve_id == normalized).first()
