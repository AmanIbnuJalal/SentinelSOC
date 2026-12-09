from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.vulnerability import Vulnerability
from app.schemas.vulnerability import DashboardSummaryResponse, PrioritizationConfigSchema
from app.services.prioritizer import get_or_create_prioritization_config
from app.services.serializer import build_sync_overview, serialize_vuln_list_item

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


def _build_trend(db: Session, days: int) -> list[dict]:
    now = datetime.now(timezone.utc)
    start_dt = now - timedelta(days=days)
    rows = (
        db.query(
            func.date(Vulnerability.published_date).label("day"),
            func.count(Vulnerability.id).label("total"),
            func.sum(
                case(
                    (
                        Vulnerability.priority_level.in_(["P0", "P1"]),
                        1,
                    ),
                    else_=0,
                )
            ).label("high_priority"),
        )
        .filter(Vulnerability.published_date.is_not(None), Vulnerability.published_date >= start_dt)
        .group_by(func.date(Vulnerability.published_date))
        .order_by(func.date(Vulnerability.published_date).asc())
        .all()
    )

    by_day = {
        str(r.day): {"total": int(r.total or 0), "high_priority": int(r.high_priority or 0)}
        for r in rows
        if r.day
    }

    series: list[dict] = []
    for offset in range(days - 1, -1, -1):
        d = (now - timedelta(days=offset)).date()
        key = d.isoformat()
        vals = by_day.get(key, {"total": 0, "high_priority": 0})
        series.append(
            {
                "date": key,
                "label": d.strftime("%b %d"),
                "total": vals["total"],
                "high_priority": vals["high_priority"],
            }
        )
    return series


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(db: Session = Depends(get_db)):
    total_cves = db.query(func.count(Vulnerability.id)).scalar() or 0

    critical_cvss_count = (
        db.query(func.count(Vulnerability.id))
        .filter(func.lower(Vulnerability.cvss_severity) == "critical")
        .scalar()
        or 0
    )

    priority_rows = (
        db.query(Vulnerability.priority_level, func.count(Vulnerability.id))
        .group_by(Vulnerability.priority_level)
        .all()
    )
    priority_dist = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "UNASSESSED": 0}
    for lvl, cnt in priority_rows:
        if lvl in priority_dist:
            priority_dist[lvl] = int(cnt)

    sev_rows = (
        db.query(Vulnerability.cvss_severity, func.count(Vulnerability.id))
        .group_by(Vulnerability.cvss_severity)
        .all()
    )
    severity_dist = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Not Available": 0,
    }
    for sev, cnt in sev_rows:
        if not sev:
            severity_dist["Not Available"] += int(cnt)
        else:
            key = sev.title()
            if key in severity_dist:
                severity_dist[key] += int(cnt)
            else:
                severity_dist["Not Available"] += int(cnt)

    kev_count = (
        db.query(func.count(Vulnerability.id)).filter(Vulnerability.is_kev.is_(True)).scalar() or 0
    )
    kev_ransomware_count = (
        db.query(func.count(Vulnerability.id))
        .filter(
            Vulnerability.is_kev.is_(True),
            func.lower(Vulnerability.kev_ransomware_use) == "known",
        )
        .scalar()
        or 0
    )
    thirty_days_ago = date.today() - timedelta(days=30)
    kev_recent_30d = (
        db.query(func.count(Vulnerability.id))
        .filter(
            Vulnerability.is_kev.is_(True),
            Vulnerability.kev_date_added.is_not(None),
            Vulnerability.kev_date_added >= thirty_days_ago,
        )
        .scalar()
        or 0
    )

    high_epss_count = (
        db.query(func.count(Vulnerability.id))
        .filter(Vulnerability.epss_score.is_not(None), Vulnerability.epss_score >= 0.50)
        .scalar()
        or 0
    )
    very_high_epss_count = (
        db.query(func.count(Vulnerability.id))
        .filter(Vulnerability.epss_score.is_not(None), Vulnerability.epss_score >= 0.70)
        .scalar()
        or 0
    )

    avg_cvss_raw = (
        db.query(func.avg(Vulnerability.cvss_score))
        .filter(Vulnerability.cvss_score.is_not(None))
        .scalar()
    )
    avg_epss_raw = (
        db.query(func.avg(Vulnerability.epss_score))
        .filter(Vulnerability.epss_score.is_not(None))
        .scalar()
    )

    # EPSS 10-bucket histogram (0-10%, 10-20%, ..., 90-100%)
    epss_scores = [
        r[0]
        for r in db.query(Vulnerability.epss_score).filter(Vulnerability.epss_score.is_not(None)).all()
    ]
    buckets = [0] * 10
    for score in epss_scores:
        idx = min(9, max(0, int(score * 10)))
        buckets[idx] += 1
    epss_histogram = [
        {
            "label": f"{i * 10}-{(i + 1) * 10}%",
            "short_label": f"{i * 10}%",
            "count": buckets[i],
        }
        for i in range(10)
    ]

    # CVSS vs EPSS comparison points (sample up to 220 diverse CVEs with both scores)
    kev_points = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.is_kev.is_(True),
            Vulnerability.cvss_score.is_not(None),
            Vulnerability.epss_score.is_not(None),
        )
        .order_by(Vulnerability.epss_score.desc())
        .limit(110)
        .all()
    )
    non_kev_points = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.is_kev.is_(False),
            Vulnerability.cvss_score.is_not(None),
            Vulnerability.epss_score.is_not(None),
        )
        .order_by(Vulnerability.epss_score.desc(), Vulnerability.cvss_score.desc())
        .limit(110)
        .all()
    )
    cvss_vs_epss_points = [
        {
            "cve_id": v.cve_id,
            "cvss": v.cvss_score,
            "epss_pct": round(v.epss_score * 100, 2),
            "is_kev": bool(v.is_kev),
            "priority_level": v.priority_level,
            "product": v.products_summary or v.vendors_summary or "Not Available",
        }
        for v in (kev_points + non_kev_points)
    ]

    latest_discovered = (
        db.query(Vulnerability)
        .filter(Vulnerability.published_date.is_not(None))
        .order_by(Vulnerability.published_date.desc())
        .limit(6)
        .all()
    )
    recently_modified = (
        db.query(Vulnerability)
        .filter(Vulnerability.last_modified_date.is_not(None))
        .order_by(Vulnerability.last_modified_date.desc())
        .limit(6)
        .all()
    )
    top_priority = (
        db.query(Vulnerability)
        .order_by(
            Vulnerability.priority_rank.asc(),
            case((Vulnerability.epss_score.is_(None), 1), else_=0).asc(),
            Vulnerability.epss_score.desc(),
            case((Vulnerability.cvss_score.is_(None), 1), else_=0).asc(),
            Vulnerability.cvss_score.desc(),
        )
        .limit(8)
        .all()
    )

    kev_latest = (
        db.query(Vulnerability.kev_date_added)
        .filter(Vulnerability.is_kev.is_(True), Vulnerability.kev_date_added.is_not(None))
        .order_by(Vulnerability.kev_date_added.desc())
        .first()
    )

    cfg = get_or_create_prioritization_config(db)

    return DashboardSummaryResponse(
        total_cves=total_cves,
        critical_cvss_count=critical_cvss_count,
        p0_critical_count=priority_dist["P0"],
        p1_high_count=priority_dist["P1"],
        p2_medium_count=priority_dist["P2"],
        p3_low_count=priority_dist["P3"],
        unassessed_count=priority_dist["UNASSESSED"],
        kev_count=kev_count,
        kev_ransomware_count=kev_ransomware_count,
        kev_recent_30d_count=kev_recent_30d,
        high_epss_count=high_epss_count,
        very_high_epss_count=very_high_epss_count,
        avg_cvss=round(float(avg_cvss_raw), 2) if avg_cvss_raw is not None else None,
        avg_epss=round(float(avg_epss_raw) * 100, 2) if avg_epss_raw is not None else None,
        severity_distribution=severity_dist,
        priority_distribution=priority_dist,
        epss_histogram=epss_histogram,
        trend_30d=_build_trend(db, 30),
        trend_90d=_build_trend(db, 90),
        cvss_vs_epss_points=cvss_vs_epss_points,
        kev_stats={
            "total": kev_count,
            "ransomware_known": kev_ransomware_count,
            "added_last_30d": kev_recent_30d,
            "latest_date_added": kev_latest[0].isoformat() if kev_latest and kev_latest[0] else None,
        },
        latest_discovered=[serialize_vuln_list_item(v) for v in latest_discovered],
        recently_modified=[serialize_vuln_list_item(v) for v in recently_modified],
        top_priority=[serialize_vuln_list_item(v) for v in top_priority],
        sync_overview=build_sync_overview(db),
        prioritization_config=PrioritizationConfigSchema.model_validate(cfg),
    )
