import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.config import settings
from app.models.vulnerability import PrioritizationConfig, Vulnerability

PRIORITY_DISCLOSURE = (
    "Project-specific initial triage rules (not an official NIST or CISA scoring standard)."
)

PRIORITY_RANKS = {
    "P0": 0,
    "P1": 1,
    "P2": 2,
    "P3": 3,
    "UNASSESSED": 4,
}


@dataclass
class PrioritizationThresholds:
    p1_epss_min: float
    p1_cvss_min: float
    p1_cvss_epss_min: float
    p2_cvss_min: float
    p2_epss_min: float

    def to_dict(self) -> dict[str, float]:
        return {
            "p1_epss_min": self.p1_epss_min,
            "p1_cvss_min": self.p1_cvss_min,
            "p1_cvss_epss_min": self.p1_cvss_epss_min,
            "p2_cvss_min": self.p2_cvss_min,
            "p2_epss_min": self.p2_epss_min,
        }


def get_or_create_prioritization_config(db: Session) -> PrioritizationConfig:
    config = db.query(PrioritizationConfig).first()
    if config is None:
        config = PrioritizationConfig(
            p1_epss_min=settings.PRIORITY_P1_EPSS_MIN,
            p1_cvss_min=settings.PRIORITY_P1_CVSS_MIN,
            p1_cvss_epss_min=settings.PRIORITY_P1_CVSS_EPSS_MIN,
            p2_cvss_min=settings.PRIORITY_P2_CVSS_MIN,
            p2_epss_min=settings.PRIORITY_P2_EPSS_MIN,
        )
        db.add(config)
        db.commit()
        db.refresh(config)
    return config


def get_thresholds(db: Session) -> PrioritizationThresholds:
    cfg = get_or_create_prioritization_config(db)
    return PrioritizationThresholds(
        p1_epss_min=cfg.p1_epss_min,
        p1_cvss_min=cfg.p1_cvss_min,
        p1_cvss_epss_min=cfg.p1_cvss_epss_min,
        p2_cvss_min=cfg.p2_cvss_min,
        p2_epss_min=cfg.p2_epss_min,
    )


def evaluate_priority(
    *,
    is_kev: bool,
    cvss_score: float | None,
    cvss_severity: str | None,
    cvss_version: str | None,
    epss_score: float | None,
    epss_percentile: float | None,
    epss_date: Any | None,
    kev_date_added: Any | None,
    kev_ransomware_use: str | None,
    thresholds: PrioritizationThresholds,
) -> tuple[str, str, int, str, dict[str, Any]]:
    """
    Evaluate vulnerability priority transparently using KEV, EPSS, and CVSS together.
    Never lets low EPSS downgrade a known KEV vulnerability.
    Never invents missing CVSS or EPSS values.
    """
    epss_pct = round(epss_score * 100, 2) if epss_score is not None else None
    percentile_pct = round(epss_percentile * 100, 2) if epss_percentile is not None else None

    kev_contrib = {
        "present": bool(is_kev),
        "date_added": kev_date_added.isoformat() if hasattr(kev_date_added, "isoformat") else kev_date_added,
        "ransomware_use": kev_ransomware_use,
        "contribution": (
            "Listed in CISA KEV catalog (active exploitation confirmed); overrides CVSS/EPSS."
            if is_kev
            else "Not listed in CISA KEV catalog."
        ),
    }

    cvss_contrib = {
        "available": cvss_score is not None,
        "score": cvss_score,
        "severity": cvss_severity,
        "version": cvss_version,
        "contribution": (
            f"CVSS v{cvss_version or '?'} base score {cvss_score:.1f} ({cvss_severity or 'Unclassified'}) "
            "measures technical severity, not exploitation probability."
            if cvss_score is not None
            else "CVSS assessment is not yet available."
        ),
    }

    epss_contrib = {
        "available": epss_score is not None,
        "score": epss_score,
        "percentage": epss_pct,
        "percentile_percentage": percentile_pct,
        "date": epss_date.isoformat() if hasattr(epss_date, "isoformat") else epss_date,
        "contribution": (
            f"EPSS estimates {epss_pct:.2f}% probability of exploitation in the next 30 days "
            f"(percentile: {percentile_pct:.2f}%)."
            if epss_score is not None and percentile_pct is not None
            else (
                f"EPSS estimates {epss_pct:.2f}% probability of exploitation in the next 30 days."
                if epss_score is not None
                else "EPSS exploitation probability score is not yet available."
            )
        ),
    }

    # Rule evaluation
    if is_kev:
        level, label = "P0", "CRITICAL"
        rule = "P0_KEV_PRECEDENCE"
        reason = (
            "CRITICAL (P0): Listed in the CISA Known Exploited Vulnerabilities (KEV) catalog. "
            "KEV status takes precedence regardless of CVSS or EPSS scores."
        )
        if kev_ransomware_use and kev_ransomware_use.lower() == "known":
            reason += " Associated with known ransomware campaign usage."
    elif epss_score is not None and epss_score >= thresholds.p1_epss_min:
        level, label = "P1", "HIGH"
        rule = "P1_HIGH_EPSS"
        reason = (
            f"HIGH (P1): Not in CISA KEV, but EPSS score ({epss_pct:.2f}%) meets or exceeds "
            f"the {thresholds.p1_epss_min * 100:.0f}% high-exploitation-probability threshold."
        )
    elif (
        cvss_score is not None
        and epss_score is not None
        and cvss_score >= thresholds.p1_cvss_min
        and epss_score >= thresholds.p1_cvss_epss_min
    ):
        level, label = "P1", "HIGH"
        rule = "P1_CRITICAL_CVSS_ELEVATED_EPSS"
        reason = (
            f"HIGH (P1): Not in CISA KEV, but combines critical CVSS ({cvss_score:.1f} >= "
            f"{thresholds.p1_cvss_min:.1f}) with elevated EPSS ({epss_pct:.2f}% >= "
            f"{thresholds.p1_cvss_epss_min * 100:.0f}%)."
        )
    elif (cvss_score is not None and cvss_score >= thresholds.p2_cvss_min) or (
        epss_score is not None and epss_score >= thresholds.p2_epss_min
    ):
        level, label = "P2", "MEDIUM"
        rule = "P2_HIGH_CVSS_OR_MODERATE_EPSS"
        triggers = []
        if cvss_score is not None and cvss_score >= thresholds.p2_cvss_min:
            triggers.append(f"CVSS {cvss_score:.1f} >= {thresholds.p2_cvss_min:.1f}")
        if epss_score is not None and epss_score >= thresholds.p2_epss_min:
            triggers.append(f"EPSS {epss_pct:.2f}% >= {thresholds.p2_epss_min * 100:.0f}%")
        reason = f"MEDIUM (P2): Not in KEV or P1; meets threshold via {' and '.join(triggers)}."
        if cvss_score is not None and cvss_score >= thresholds.p1_cvss_min and (
            epss_score is None or epss_score < thresholds.p1_cvss_epss_min
        ):
            reason += (
                " Note: High CVSS severity alone does not elevate to P1 without supporting "
                "exploitation probability (EPSS)."
            )
    elif cvss_score is not None or epss_score is not None:
        level, label = "P3", "LOW"
        rule = "P3_REMAINING_ASSESSED"
        reason = (
            "LOW (P3): Assessment data is available and falls below P0/P1/P2 escalation thresholds."
        )
    else:
        level, label = "UNASSESSED", "UNASSESSED"
        rule = "UNASSESSED_INSUFFICIENT_DATA"
        reason = (
            "UNASSESSED: Neither CVSS nor EPSS assessment data is available yet, and CVE is not in CISA KEV."
        )

    breakdown = {
        "rule_matched": rule,
        "priority_level": level,
        "priority_label": label,
        "kev": kev_contrib,
        "cvss": cvss_contrib,
        "epss": epss_contrib,
        "thresholds_used": thresholds.to_dict(),
        "disclaimer": PRIORITY_DISCLOSURE,
    }
    return level, label, PRIORITY_RANKS[level], reason, breakdown


def apply_priority_to_vulnerability(
    vuln: Vulnerability,
    thresholds: PrioritizationThresholds,
) -> None:
    level, label, rank, reason, breakdown = evaluate_priority(
        is_kev=bool(vuln.is_kev),
        cvss_score=vuln.cvss_score,
        cvss_severity=vuln.cvss_severity,
        cvss_version=vuln.cvss_version,
        epss_score=vuln.epss_score,
        epss_percentile=vuln.epss_percentile,
        epss_date=vuln.epss_date,
        kev_date_added=vuln.kev_date_added,
        kev_ransomware_use=vuln.kev_ransomware_use,
        thresholds=thresholds,
    )
    vuln.priority_level = level
    vuln.priority_label = label
    vuln.priority_rank = rank
    vuln.priority_reason = reason
    vuln.priority_breakdown = json.dumps(breakdown)


def recalculate_all_priorities(db: Session) -> int:
    thresholds = get_thresholds(db)
    vulns = db.query(Vulnerability).all()
    for vuln in vulns:
        apply_priority_to_vulnerability(vuln, thresholds)
    db.commit()
    return len(vulns)
