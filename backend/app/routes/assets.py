from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.asset import Asset
from app.models.epss_snapshot import EpssSnapshot
from app.models.vulnerability import Vulnerability, AffectedProduct
from app.services.auth_service import require_admin

router = APIRouter(prefix="/api/assets", tags=["Asset Inventory"])


class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    vendor: str | None = Field(default=None, max_length=255)
    product: str | None = Field(default=None, max_length=255)
    product_version: str | None = Field(default=None, max_length=255)
    environment: str | None = Field(default=None, max_length=100)
    internet_facing: bool = False
    criticality: str = "medium"
    notes: str | None = Field(default=None, max_length=2000)


def _serialize_asset(asset: Asset) -> dict:
    return {
        "id": asset.id,
        "name": asset.name,
        "vendor": asset.vendor,
        "product": asset.product,
        "product_version": asset.product_version,
        "environment": asset.environment,
        "internet_facing": asset.internet_facing,
        "criticality": asset.criticality,
        "notes": asset.notes,
        "created_at": asset.created_at,
        "updated_at": asset.updated_at,
    }


@router.get("/")
def list_assets(db: Session = Depends(get_db)):
    return {"items": [_serialize_asset(asset) for asset in db.query(Asset).order_by(Asset.updated_at.desc()).all()]}


@router.post("/")
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    _admin: dict = Depends(require_admin),
):
    criticality = payload.criticality.strip().lower()
    if criticality not in {"low", "medium", "high", "critical"}:
        raise HTTPException(status_code=400, detail="Criticality must be low, medium, high or critical.")
    asset_data = payload.model_dump()
    asset_data["criticality"] = criticality
    asset = Asset(**asset_data)
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return _serialize_asset(asset)


@router.get("/{asset_id}/matches")
def get_asset_matches(asset_id: int, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")

    matches = []
    products = db.query(AffectedProduct).join(Vulnerability).all()
    seen: set[int] = set()
    for affected in products:
        vendor = (asset.vendor or "").lower().strip()
        product = (asset.product or "").lower().strip()
        if not product:
            continue
        vendor_match = not vendor or vendor in affected.vendor.lower() or affected.vendor.lower() in vendor
        product_match = product in affected.product.lower() or affected.product.lower() in product
        if vendor_match and product_match and affected.vulnerability_id not in seen:
            seen.add(affected.vulnerability_id)
            vuln = affected.vulnerability
            context = "Confirmed vendor/product name match" if vendor_match and product_match else "Uncertain name match"
            matches.append({
                "cve_id": vuln.cve_id,
                "title": vuln.title,
                "priority_level": vuln.priority_level,
                "cvss_score": vuln.cvss_score,
                "epss_score": vuln.epss_score,
                "is_kev": vuln.is_kev,
                "match_status": context,
                "version_status": "Uncertain — product versions are not available or verified against fixed versions",
                "asset_context": (
                    f"{asset.environment or 'unspecified environment'}, "
                    f"{'internet-facing' if asset.internet_facing else 'internal'}, "
                    f"{asset.criticality} criticality"
                ),
            })
    return {"asset": _serialize_asset(asset), "matches": matches}


@router.get("/epss/{cve_id}/history")
def get_epss_history(cve_id: str, db: Session = Depends(get_db)):
    vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == cve_id.strip().upper()).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="CVE not found.")
    rows = (
        db.query(EpssSnapshot)
        .filter(EpssSnapshot.vulnerability_id == vuln.id)
        .order_by(EpssSnapshot.score_date.asc())
        .all()
    )
    points = [
        {
            "date": row.score_date.isoformat(),
            "epss_score": row.epss_score,
            "epss_percentile": row.epss_percentile,
        }
        for row in rows
    ]
    return {
        "cve_id": vuln.cve_id,
        "current": vuln.epss_score,
        "previous": points[-2]["epss_score"] if len(points) >= 2 else None,
        "change": (
            points[-1]["epss_score"] - points[-2]["epss_score"]
            if len(points) >= 2
            else None
        ),
        "coverage": "available" if points else "not yet available",
        "points": points,
    }


@router.get("/{asset_id}/graph")
def get_asset_graph(asset_id: int, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")

    nodes = [{
        "id": f"asset:{asset.id}",
        "label": asset.name,
        "type": "asset",
        "qualified": "registered by administrator",
    }]
    edges = []
    products = db.query(AffectedProduct).join(Vulnerability).all()
    seen_cves: set[str] = set()
    for affected in products:
        vendor = (asset.vendor or "").lower().strip()
        product = (asset.product or "").lower().strip()
        if not product:
            continue
        vendor_match = not vendor or vendor in affected.vendor.lower() or affected.vendor.lower() in vendor
        product_match = product in affected.product.lower() or affected.product.lower() in product
        if not (vendor_match and product_match):
            continue
        vuln = affected.vulnerability
        cve_node = f"cve:{vuln.cve_id}"
        if vuln.cve_id not in seen_cves:
            nodes.append({
                "id": cve_node,
                "label": vuln.cve_id,
                "type": "cve",
                "qualified": "uncertain vendor/product name match; version not verified",
            })
            seen_cves.add(vuln.cve_id)
        edges.append({
            "source": f"asset:{asset.id}",
            "target": cve_node,
            "label": "possible affected relationship",
            "qualified": True,
        })
        for cwe in vuln.cwes:
            cwe_node = f"cwe:{cwe.cwe_id}"
            if not any(node["id"] == cwe_node for node in nodes):
                nodes.append({
                    "id": cwe_node,
                    "label": cwe.cwe_id,
                    "type": "cwe",
                    "qualified": "source-provided CWE association",
                })
            edges.append({
                "source": cve_node,
                "target": cwe_node,
                "label": "associated weakness",
                "qualified": True,
            })

    return {
        "disclaimer": "Relationships are limited to verified registry data and uncertain name matches. No real attack chain is asserted.",
        "nodes": nodes,
        "edges": edges,
    }
