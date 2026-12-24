"""API call log model — legal compliance evidence.

All API calls are logged to prove passive-only activity.
API keys are masked before storage (SECURE_CODING.md section 3).
"""

from datetime import datetime

from sqlalchemy import JSON, DateTime, Index, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class APICallLog(Base):
    __tablename__ = "api_call_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    endpoint: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str] = mapped_column(String(10), nullable=False, default="GET")
    request_params: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")
    response_status: Mapped[int | None] = mapped_column(Integer)
    response_size: Mapped[int | None] = mapped_column(Integer)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    error_message: Mapped[str | None] = mapped_column(Text)
    called_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    __table_args__ = (
        Index("idx_api_log_source", "source"),
        Index("idx_api_log_called", "called_at"),
    )

    def __repr__(self) -> str:
        return f"<APICallLog(source={self.source}, endpoint={self.endpoint})>"
