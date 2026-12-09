import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models.vulnerability import (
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
)
from app.services.http_client import fetch_json_with_retry

logger = logging.getLogger("sentinelsoc.github")


def _headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2026-03-10",
    }
    if settings.GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {settings.GITHUB_TOKEN}"
    return headers


async def sync_github_advisories(db: Session) -> dict[str, Any]:
    source_name = "GITHUB_ADVISORIES"
    status_rec = get_or_create_sync_status(db, source_name)
    mark_sync_started(db, source_name)
    next_run = datetime.now(timezone.utc) + timedelta(hours=24)

    try:
        processed = 0
        async with httpx.AsyncClient() as client:
            data = await fetch_json_with_retry(
                client,
                settings.GITHUB_ADVISORIES_URL,
                params={"per_page": 100, "sort": "updated", "direction": "desc"},
                headers=_headers(),
                max_retries=settings.MAX_RETRIES,
                timeout=settings.REQUEST_TIMEOUT_SECONDS,
            )

        if not isinstance(data, list):
            raise ValueError("GitHub advisories response was not a JSON array.")

        for advisory in data:
            cve_id = advisory.get("cve_id")
            ghsa_id = advisory.get("ghsa_id")
            if not cve_id and not ghsa_id:
                continue
            cve_key = str(cve_id).strip().upper() if cve_id else None
            if not cve_key:
                continue

            vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == cve_key).first()
            if vuln is None:
                vuln = Vulnerability(cve_id=cve_key)
                db.add(vuln)
                db.flush()

            ghsa_list = []
            if vuln.ghsa_ids:
                try:
                    ghsa_list = json.loads(vuln.ghsa_ids)
                except json.JSONDecodeError:
                    ghsa_list = []
            if ghsa_id and ghsa_id not in ghsa_list:
                ghsa_list.append(ghsa_id)
            vuln.ghsa_ids = json.dumps(sorted(set(ghsa_list)))

            if advisory.get("summary") and not vuln.title:
                vuln.title = str(advisory["summary"])[:500]
            if advisory.get("description") and not vuln.description:
                vuln.description = str(advisory["description"])

            observations = {}
            if vuln.source_observations:
                try:
                    observations = json.loads(vuln.source_observations)
                except json.JSONDecodeError:
                    observations = {}
            observations["GITHUB_ADVISORIES"] = {
                "ghsa_id": ghsa_id,
                "severity": advisory.get("severity"),
                "cvss": advisory.get("cvss"),
                "cwes": advisory.get("cwes"),
                "identifiers": advisory.get("identifiers"),
                "vulnerabilities": advisory.get("vulnerabilities"),
                "published_at": advisory.get("published_at"),
                "updated_at": advisory.get("updated_at"),
                "html_url": advisory.get("html_url"),
            }
            vuln.source_observations = json.dumps(observations)
            vuln.sources_present = merge_source_tags(vuln.sources_present, "GITHUB_ADVISORIES")

            for cwe in advisory.get("cwes") or []:
                cwe_id = cwe.get("cwe_id") if isinstance(cwe, dict) else None
                if cwe_id and cwe_id not in {item.cwe_id for item in vuln.cwes}:
                    vuln.cwes.append(VulnerabilityCwe(
                        cwe_id=str(cwe_id),
                        description=cwe.get("name") if isinstance(cwe, dict) else None,
                        source="GITHUB_ADVISORIES",
                    ))

            html_url = advisory.get("html_url")
            if html_url and html_url not in {item.url for item in vuln.references}:
                vuln.references.append(VulnerabilityReference(
                    url=str(html_url),
                    source_name="GitHub Security Advisories",
                    tags=json.dumps(["security-advisory"]),
                ))
            processed += 1

        db.commit()
        total_in_db = db.query(Vulnerability).count()
        mark_sync_success(
            db,
            source_name,
            records_processed=processed,
            total_records_source=total_in_db,
            next_scheduled_at=next_run,
        )
        logger.info("GitHub advisory sync completed: %s records.", processed)
        return {
            "source": source_name,
            "status": "operational",
            "records_processed": processed,
        }
    except Exception as exc:
        db.rollback()
        logger.exception("GitHub advisory sync failed: %s", exc)
        mark_sync_error(db, source_name, str(exc), next_scheduled_at=next_run)
        raise
