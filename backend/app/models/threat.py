"""Threat model — identified threat findings against assets.

Scoring uses 3 severity levels (Critical/High/Medium).
Formula: final_deduction = base_deduction * exploit_multiplier * staleness_multiplier
Asset score = max(0, 100 - sum(final_deductions))
"""

import enum
from datetime import datetime

from sqlalchemy import (
    JSON,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Numeric,
    SmallInteger,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin


class ThreatSeverity(str, enum.Enum):
    CRITICAL = "critical"  # -30 ~ -40
    HIGH = "high"          # -20 ~ -25
    MEDIUM = "medium"      # -5 ~ -10


class ThreatConfidence(str, enum.Enum):
    UNCONFIRMED = "unconfirmed"  # Single source
    CONFIRMED = "confirmed"      # 2+ sources


class Threat(TimestampMixin, Base):
    __tablename__ = "threats"

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[ThreatSeverity] = mapped_column(
        Enum(ThreatSeverity, name="threat_severity_enum"),
        nullable=False,
    )
    base_deduction: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    exploit_multiplier: Mapped[float] = mapped_column(
        Numeric(3, 2), nullable=False, default=1.0,
    )
    staleness_multiplier: Mapped[float] = mapped_column(
        Numeric(3, 2), nullable=False, default=1.0,
    )
    final_deduction: Mapped[float] = mapped_column(
        Numeric(6, 2), nullable=False,
    )
    confidence: Mapped[ThreatConfidence] = mapped_column(
        Enum(ThreatConfidence, name="threat_confidence_enum"),
        nullable=False,
        default=ThreatConfidence.UNCONFIRMED,
    )
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    source_data: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")
    cve_id: Mapped[str | None] = mapped_column(String(20))
    # 교차 소스 검증 (논문 기반: cross-source validation + weighted scoring)
    validation_score: Mapped[float] = mapped_column(
        Numeric(3, 2), nullable=False, default=0.5, server_default="0.50",
    )
    cross_sources: Mapped[dict] = mapped_column(
        JSON, default=list, server_default="[]",
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Relationships
    asset: Mapped["Asset"] = relationship(back_populates="threats")  # noqa: F821
    verifications: Mapped[list["VerificationLog"]] = relationship(  # noqa: F821
        back_populates="threat", cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("idx_threats_asset", "asset_id"),
        Index("idx_threats_severity", "severity"),
        Index("idx_threats_confidence", "confidence"),
        Index("idx_threats_detected", "detected_at"),
    )

    def __repr__(self) -> str:
        return f"<Threat(id={self.id}, title={self.title}, severity={self.severity})>"
