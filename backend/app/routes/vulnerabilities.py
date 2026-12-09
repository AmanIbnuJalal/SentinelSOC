import re
import csv
import io
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.vulnerability import Vulnerability
from app.schemas.vulnerability import (
    PaginatedVulnerabilitiesResponse,
    VulnerabilityDetailResponse,
)
from app.services.epss_service import fetch_single_cve_epss
from app.services.nvd_service import fetch_single_cve_from_nvd
from app.services.serializer import serialize_vuln_detail, serialize_vuln_list_item
from app.services.osv_service import fetch_osv_by_id

router = APIRouter(prefix="/api/vulnerabilities", tags=["Vulnerabilities"])

CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@router.get("/", response_model=PaginatedVulnerabilitiesResponse)
def list_vulnerabilities(
    q: str | None = Query(default=None, description="Search CVE ID, vendor, product, or description"),
    severity: str | None = Query(default=None, description="Filter by CVSS severity"),
    priority: str | None = Query(default=None, description="Filter by priority (P0, P1, P2, P3, UNASSESSED)"),
    kev: str | None = Query(default=None, description="Filter by KEV status (all, true, false, ransomware)"),
    epss_min: float | None = Query(default=None, ge=0.0, le=1.0),
    epss_max: float | None = Query(default=None, ge=0.0, le=1.0),
    sort_by: str = Query(default="priority", description="priority | cvss | epss | published_date | last_modified_date"),
    sort_order: str = Query(default="asc", description="asc | desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(Vulnerability)

    if q and q.strip():
        term = f"%{q.strip()}%"
        query = query.filter(
            or_(
                Vulnerability.cve_id.ilike(term),
                Vulnerability.title.ilike(term),
                Vulnerability.description.ilike(term),
                Vulnerability.vendors_summary.ilike(term),
                Vulnerability.products_summary.ilike(term),
                Vulnerability.cwes_summary.ilike(term),
            )
        )

    if severity and severity.lower() != "all":
        if severity.lower() in ("not available", "unassessed", "none"):
            query = query.filter(Vulnerability.cvss_severity.is_(None))
        else:
            query = query.filter(func.lower(Vulnerability.cvss_severity) == severity.strip().lower())

    if priority and priority.lower() != "all":
        query = query.filter(func.upper(Vulnerability.priority_level) == priority.strip().upper())

    if kev and kev.lower() != "all":
        kev_val = kev.strip().lower()
        if kev_val in ("true", "1", "yes", "kev"):
            query = query.filter(Vulnerability.is_kev.is_(True))
        elif kev_val in ("false", "0", "no"):
            query = query.filter(Vulnerability.is_kev.is_(False))
        elif kev_val == "ransomware":
            query = query.filter(
                Vulnerability.is_kev.is_(True),
                func.lower(Vulnerability.kev_ransomware_use) == "known",
            )

    if epss_min is not None:
        query = query.filter(Vulnerability.epss_score.is_not(None), Vulnerability.epss_score >= epss_min)
    if epss_max is not None:
        query = query.filter(Vulnerability.epss_score.is_not(None), Vulnerability.epss_score <= epss_max)

    total = query.count()

    is_desc = sort_order.strip().lower() == "desc"
    sort_key = sort_by.strip().lower()

    if sort_key == "cvss":
        null_order = case((Vulnerability.cvss_score.is_(None), 1), else_=0)
        primary_col = (
            Vulnerability.cvss_score.desc() if is_desc else Vulnerability.cvss_score.asc()
        )
        query = query.order_by(null_order.asc(), primary_col, Vulnerability.epss_score.desc())
    elif sort_key == "epss":
        null_order = case((Vulnerability.epss_score.is_(None), 1), else_=0)
        primary_col = (
            Vulnerability.epss_score.desc() if is_desc else Vulnerability.epss_score.asc()
        )
        query = query.order_by(null_order.asc(), primary_col, Vulnerability.cvss_score.desc())
    elif sort_key == "published_date":
        null_order = case((Vulnerability.published_date.is_(None), 1), else_=0)
        primary_col = (
            Vulnerability.published_date.desc() if is_desc else Vulnerability.published_date.asc()
        )
        query = query.order_by(null_order.asc(), primary_col)
    elif sort_key == "last_modified_date":
        null_order = case((Vulnerability.last_modified_date.is_(None), 1), else_=0)
        primary_col = (
            Vulnerability.last_modified_date.desc()
            if is_desc
            else Vulnerability.last_modified_date.asc()
        )
        query = query.order_by(null_order.asc(), primary_col)
    else:
        # Default: priority rank (P0->P1->P2->P3->UNASSESSED), then EPSS desc, then CVSS desc
        rank_col = (
            Vulnerability.priority_rank.desc() if is_desc else Vulnerability.priority_rank.asc()
        )
        epss_null = case((Vulnerability.epss_score.is_(None), 1), else_=0)
        cvss_null = case((Vulnerability.cvss_score.is_(None), 1), else_=0)
        query = query.order_by(
            rank_col,
            epss_null.asc(),
            Vulnerability.epss_score.desc(),
            cvss_null.asc(),
            Vulnerability.cvss_score.desc(),
            Vulnerability.published_date.desc(),
        )

    total_pages = max(1, (total + page_size - 1) // page_size)
    offset = (page - 1) * page_size
    rows = query.offset(offset).limit(page_size).all()

    return PaginatedVulnerabilitiesResponse(
        items=[serialize_vuln_list_item(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/export/csv")
def export_vulnerabilities_csv(db: Session = Depends(get_db)):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "CVE ID", "Title", "CVSS Score", "CVSS Severity", "EPSS Score",
        "EPSS Percentile", "CISA KEV", "Priority", "Published", "Modified",
    ])
    for vuln in db.query(Vulnerability).order_by(Vulnerability.priority_rank.asc()).all():
        writer.writerow([
            vuln.cve_id,
            vuln.title or "",
            vuln.cvss_score if vuln.cvss_score is not None else "",
            vuln.cvss_severity or "",
            vuln.epss_score if vuln.epss_score is not None else "",
            vuln.epss_percentile if vuln.epss_percentile is not None else "",
            "Yes" if vuln.is_kev else "No",
            vuln.priority_level,
            vuln.published_date.isoformat() if vuln.published_date else "",
            vuln.last_modified_date.isoformat() if vuln.last_modified_date else "",
        ])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinelsoc-vulnerabilities.csv"},
    )


@router.get("/{cve_id}", response_model=VulnerabilityDetailResponse)
def get_vulnerability_detail(cve_id: str, db: Session = Depends(get_db)):
    normalized = cve_id.strip().upper()
    vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == normalized).first()
    if vuln is None:
        raise HTTPException(status_code=404, detail=f"{normalized} not found in local database.")
    return serialize_vuln_detail(vuln)


@router.post("/{cve_id}/osv")
async def lookup_cve_in_osv(cve_id: str, db: Session = Depends(get_db)):
    normalized = cve_id.strip().upper()
    if not CVE_REGEX.match(normalized):
        raise HTTPException(status_code=400, detail="Invalid CVE identifier format.")
    try:
        record = await fetch_osv_by_id(db, normalized)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"OSV lookup failed: {exc}") from exc
    if record is None:
        raise HTTPException(status_code=404, detail=f"{normalized} was not found in OSV.")
    return {"source": "OSV", "cve_id": normalized, "record": record}


@router.post("/{cve_id}/lookup", response_model=VulnerabilityDetailResponse)
async def lookup_and_enrich_cve(cve_id: str, db: Session = Depends(get_db)):
    """
    On-demand lookup of a specific CVE ID from NVD 2.0 and FIRST EPSS,
    correlating with any existing CISA KEV status in the database.
    """
    normalized = cve_id.strip().upper()
    if not CVE_REGEX.match(normalized):
        raise HTTPException(status_code=400, detail="Invalid CVE identifier format (expected CVE-YYYY-NNNN).")

    vuln = await fetch_single_cve_from_nvd(db, normalized)
    if vuln is None:
        vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == normalized).first()
        if vuln is None:
            raise HTTPException(status_code=404, detail=f"{normalized} was not found in NVD.")

    try:
        vuln = await fetch_single_cve_epss(db, vuln)
    except Exception:
        pass

    return serialize_vuln_detail(vuln)
