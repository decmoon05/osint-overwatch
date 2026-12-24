"""Verification log model — tracks human cross-verification of threats.
"""

import enum
from datetime import datetime

from sqlalchemy import DateTime, Enum, ForeignKey, Index, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class VerificationResult(str, enum.Enum):
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    PENDING = "pending"


class VerificationLog(Base):
    __tablename__ = "verification_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    threat_id: Mapped[int] = mapped_column(
        ForeignKey("threats.id", ondelete="CASCADE"),
        nullable=False,
    )
    verifier_name: Mapped[str] = mapped_column(Text, nullable=False)
    result: Mapped[VerificationResult] = mapped_column(
        Enum(VerificationResult, name="verification_result_enum"),
        nullable=False,
    )
    notes: Mapped[str | None] = mapped_column(Text)
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    threat: Mapped["Threat"] = relationship(back_populates="verifications")  # noqa: F821

    __table_args__ = (
        Index("idx_verification_threat", "threat_id"),
    )

    def __repr__(self) -> str:
        return f"<VerificationLog(threat_id={self.threat_id}, result={self.result})>"
