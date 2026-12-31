
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    ForeignKey,
    Text
)
from sqlalchemy.orm import relationship

from app.database import Base


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(String(2048), nullable=False)
    normalized_url = Column(String(2048), nullable=False)

    risk_score = Column(Integer, default=0)
    risk_level = Column(String(20), default="Unknown")
    scan_status = Column(String(30), default="pending")

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )

    findings = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan"
    )


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(
        Integer,
        ForeignKey("scans.id"),
        nullable=False
    )

    check_name = Column(String(100), nullable=False)
    status = Column(String(30), nullable=False)
    severity = Column(String(20), nullable=False)
    message = Column(Text, nullable=False)
    evidence_json = Column(Text, nullable=True)

    scan = relationship("Scan", back_populates="findings")
