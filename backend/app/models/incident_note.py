"""Incident note model — per-threat analysis notes and action records.

Allows operators to attach investigation notes, remediation steps,
and contextual analysis to individual threats.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    threat_id: Mapped[int] = mapped_column(
        ForeignKey("threats.id", ondelete="CASCADE"),
        nullable=False,
    )
    author: Mapped[str] = mapped_column(String(100), nullable=False, default="admin")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    note_type: Mapped[str] = mapped_column(
        String(30), nullable=False, default="analysis",
        # Types: analysis, remediation, escalation, observation
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    threat: Mapped["Threat"] = relationship()  # noqa: F821

    __table_args__ = (
        Index("idx_incident_notes_threat", "threat_id"),
        Index("idx_incident_notes_author", "author"),
    )

    def __repr__(self) -> str:
        return f"<IncidentNote(id={self.id}, threat_id={self.threat_id}, author={self.author})>"
