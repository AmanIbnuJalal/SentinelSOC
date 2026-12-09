import json
from typing import Any

import httpx

from app.config import settings
from app.models.vulnerability import Vulnerability, VulnerabilityReference
from app.services.http_client import fetch_json_with_retry


async def fetch_osv_by_id(db, cve_id: str) -> dict[str, Any] | None:
    normalized = cve_id.strip().upper()
    async with httpx.AsyncClient() as client:
        data = await fetch_json_with_retry(
            client,
            f"{settings.OSV_API_URL.rstrip('/')}/{normalized}",
            max_retries=settings.MAX_RETRIES,
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
    vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == normalized).first()
    if vuln is None:
        vuln = Vulnerability(cve_id=normalized)
        db.add(vuln)
        db.flush()
    if data.get("summary") and not vuln.title:
        vuln.title = str(data["summary"])[:500]
    if data.get("details") and not vuln.description:
        vuln.description = str(data["details"])

    observations = {}
    if vuln.source_observations:
        try:
            observations = json.loads(vuln.source_observations)
        except json.JSONDecodeError:
            observations = {}
    observations["OSV"] = data
    vuln.source_observations = json.dumps(observations)
    vuln.has_nvd = bool(vuln.has_nvd)

    for ref in data.get("references") or []:
        url = ref.get("url") if isinstance(ref, dict) else None
        if url and url not in {item.url for item in vuln.references}:
            vuln.references.append(VulnerabilityReference(
                url=str(url)[:1000],
                source_name="OSV",
                tags=json.dumps([ref.get("type")] if ref.get("type") else ["reference"]),
            ))
    db.commit()
    db.refresh(vuln)
    return data
