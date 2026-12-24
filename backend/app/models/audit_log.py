"""Audit log model — tracks all administrative actions for accountability.

Every state change in the system is recorded: threat management, collector runs,
report generation, manual overrides. Provides full traceability for security ops.
"""

import enum
from datetime import datetime

from sqlalchemy import DateTime, Enum, ForeignKey, Index, JSON, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AuditAction(str, enum.Enum):
    # Threat management
    THREAT_RESOLVE = "threat_resolve"
    THREAT_UNRESOLVE = "threat_unresolve"
    THREAT_FALSE_POSITIVE = "threat_false_positive"
    THREAT_ESCALATE = "threat_escalate"
    THREAT_SEVERITY_CHANGE = "threat_severity_change"
    THREAT_AUTO_RESOLVE = "threat_auto_resolve"

    # Incident notes
    INCIDENT_NOTE_ADD = "incident_note_add"
    INCIDENT_NOTE_DELETE = "incident_note_delete"

    # Collector operations
    COLLECTOR_RUN = "collector_run"
    COLLECTOR_ERROR = "collector_error"

    # Reports
    REPORT_GENERATE = "report_generate"
    AI_PROMPT_GENERATE = "ai_prompt_generate"

    # Score
    SCORE_RECALCULATE = "score_recalculate"
    SCORE_MANUAL_OVERRIDE = "score_manual_override"

    # System
    SYSTEM_CONFIG_CHANGE = "system_config_change"


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    action: Mapped[AuditAction] = mapped_column(
        Enum(AuditAction, name="audit_action_enum"),
        nullable=False,
    )
    actor: Mapped[str] = mapped_column(
        String(100), nullable=False, default="admin",
    )
    target_type: Mapped[str | None] = mapped_column(
        String(50),  # "threat", "asset", "collector", "report"
    )
    target_id: Mapped[int | None] = mapped_column()
    detail: Mapped[str | None] = mapped_column(Text)
    before_value: Mapped[dict | None] = mapped_column(JSON)
    after_value: Mapped[dict | None] = mapped_column(JSON)
    ip_address: Mapped[str | None] = mapped_column(String(45))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    __table_args__ = (
        Index("idx_audit_action", "action"),
        Index("idx_audit_target", "target_type", "target_id"),
        Index("idx_audit_actor", "actor"),
        Index("idx_audit_created", "created_at"),
    )

    def __repr__(self) -> str:
        return f"<AuditLog(action={self.action}, actor={self.actor}, target={self.target_type}:{self.target_id})>"
