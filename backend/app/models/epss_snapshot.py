from sqlalchemy import Column, Date, Float, ForeignKey, Integer, UniqueConstraint

from app.database import Base


class EpssSnapshot(Base):
    __tablename__ = "epss_snapshots"

    id = Column(Integer, primary_key=True, index=True)
    vulnerability_id = Column(
        Integer,
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    score_date = Column(Date, nullable=False, index=True)
    epss_score = Column(Float, nullable=False)
    epss_percentile = Column(Float, nullable=True)

    __table_args__ = (
        UniqueConstraint("vulnerability_id", "score_date", name="uq_epss_snapshot_vuln_date"),
    )
