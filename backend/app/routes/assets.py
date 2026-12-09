from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.asset import Asset
from app.models.epss_snapshot import EpssSnapshot
from app.models.vulnerability import Vulnerability, AffectedProduct
from app.services.auth_service import require_admin

router = APIRouter(prefix="/api/assets", tags=["Asset Inventory"])


def _normalize_name(value: str) -> str:
    return "".join(char for char in value.lower() if char.isalnum())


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
def list_assets(
    db: Session = Depends(get_db),
    admin: dict = Depends(require_admin),
):
    assets = (
        db.query(Asset)
        .filter(Asset.owner_username == admin["sub"])
        .order_by(Asset.updated_at.desc())
        .all()
    )
    return {"items": [_serialize_asset(asset) for asset in assets]}


def _owned_asset_or_404(db: Session, asset_id: int, owner_username: str) -> Asset:
    asset = (
        db.query(Asset)
        .filter(Asset.id == asset_id, Asset.owner_username == owner_username)
        .first()
    )
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    return asset


def _validate_criticality(value: str) -> str:
    criticality = value.strip().lower()
    if criticality not in {"low", "medium", "high", "critical"}:
        raise HTTPException(status_code=400, detail="Criticality must be low, medium, high or critical.")
    return criticality


@router.post("/")
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    admin: dict = Depends(require_admin),
):
    asset_data = payload.model_dump()
    asset_data["criticality"] = _validate_criticality(payload.criticality)
    asset_data["owner_username"] = admin["sub"]
    asset = Asset(**asset_data)
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return _serialize_asset(asset)


@router.get("/{asset_id}")
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    admin: dict = Depends(require_admin),
):
    return _serialize_asset(_owned_asset_or_404(db, asset_id, admin["sub"]))


@router.put("/{asset_id}")
def update_asset(
    asset_id: int,
    payload: AssetCreate,
    db: Session = Depends(get_db),
    admin: dict = Depends(require_admin),
):
    asset = _owned_asset_or_404(db, asset_id, admin["sub"])
    data = payload.model_dump()
    data["criticality"] = _validate_criticality(payload.criticality)
    for key, value in data.items():
        setattr(asset, key, value)
    db.commit()
    db.refresh(asset)
    return _serialize_asset(asset)


@router.delete("/{asset_id}")
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    admin: dict = Depends(require_admin),
):
    asset = _owned_asset_or_404(db, asset_id, admin["sub"])
    db.delete(asset)
    db.commit()
    return {"deleted": True}


@router.get("/{asset_id}/matches")
def get_asset_matches(
    asset_id: int,
    db: Session = Depends(get_db),
    admin: dict = Depends(require_admin),
):
    asset = _owned_asset_or_404(db, asset_id, admin["sub"])

    matches = []
    products = db.query(AffectedProduct).join(Vulnerability).all()
    seen: set[int] = set()
    for affected in products:
        vendor = (asset.vendor or "").lower().strip()
        product = (asset.product or "").lower().strip()
        if not product:
            continue
        vendor_match = bool(vendor) and _normalize_name(vendor) == _normalize_name(affected.vendor)
        product_match = bool(product) and _normalize_name(product) == _normalize_name(affected.product)
        if vendor_match and product_match and affected.vulnerability_id not in seen:
            seen.add(affected.vulnerability_id)
            vuln = affected.vulnerability
            cpe_version = None
            if affected.cpe_uri:
                parts = affected.cpe_uri.split(":")
                if len(parts) > 5 and parts[5] not in {"*", "-"}:
                    cpe_version = parts[5]
            version_exact = bool(asset.product_version and cpe_version == asset.product_version)
            high_exposure = asset.internet_facing and asset.criticality in {"high", "critical"}
            urgent_signal = vuln.is_kev or (
                vuln.cvss_score is not None
                and vuln.cvss_score >= 9.0
                and vuln.epss_score is not None
                and vuln.epss_score >= 0.5
            )
            matches.append({
                "cve_id": vuln.cve_id,
                "title": vuln.title,
                "priority_level": vuln.priority_level,
                "cvss_score": vuln.cvss_score,
                "epss_score": vuln.epss_score,
                "is_kev": vuln.is_kev,
                "match_status": "Uncertain name match — verify asset and product identity",
                "matched_vendor": affected.vendor,
                "matched_product": affected.product,
                "cpe_uri": affected.cpe_uri,
                "version_status": (
                    "CPE version string matches asset version, but vulnerable range/fixed-version applicability is not verified"
                    if version_exact
                    else "Unverified — stored vulnerability record does not confirm this asset version"
                ),
                "contextual_urgency": (
                    "Urgent investigation recommended"
                    if high_exposure and urgent_signal
                    else "Expedited investigation recommended"
                    if high_exposure or urgent_signal
                    else "Standard investigation"
                ),
                "contextual_factors": {
                    "internet_facing": asset.internet_facing,
                    "asset_criticality": asset.criticality,
                    "kev_listed": bool(vuln.is_kev),
                },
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
def get_asset_graph(
    asset_id: int,
    db: Session = Depends(get_db),
    admin: dict = Depends(require_admin),
):
    asset = _owned_asset_or_404(db, asset_id, admin["sub"])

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
        vendor_match = bool(vendor) and _normalize_name(vendor) == _normalize_name(affected.vendor)
        product_match = bool(product) and _normalize_name(product) == _normalize_name(affected.product)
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
