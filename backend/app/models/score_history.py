"""Score history model — time-series data for threat trend graphs.

Replaces InfluxDB (removed in v2.0). Stored in PostgreSQL with timestamp columns.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, SmallInteger, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class ScoreHistory(Base):
    __tablename__ = "score_history"

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
    )
    score: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    threat_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    calculated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # Relationships
    asset: Mapped["Asset"] = relationship(back_populates="score_history")  # noqa: F821

    __table_args__ = (
        Index("idx_score_history_asset_time", "asset_id", "calculated_at"),
        Index("idx_score_history_time", "calculated_at"),
    )

    def __repr__(self) -> str:
        return f"<ScoreHistory(asset_id={self.asset_id}, score={self.score})>"
