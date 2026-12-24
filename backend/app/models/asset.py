"""Asset model — central table for discovered domains, IPs, and code assets.

Deduplication via UNIQUE(domain_id, asset_type, normalized_value).
"""

import enum
from datetime import datetime

from sqlalchemy import JSON, DateTime, Enum, ForeignKey, Index, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin


class AssetType(str, enum.Enum):
    DOMAIN = "domain"
    IP_RANGE = "ip_range"
    IP_ADDRESS = "ip_address"
    CODE_REPO = "code_repo"
    DOCUMENT = "document"


class AssetStatus(str, enum.Enum):
    IDENTIFIED = "identified"
    PENDING = "pending"
    ANALYZED = "analyzed"
    VERIFIED = "verified"
    STALE = "stale"


class Asset(TimestampMixin, Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(
        ForeignKey("domains.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_type: Mapped[AssetType] = mapped_column(
        Enum(AssetType, name="asset_type_enum"),
        nullable=False,
    )
    value: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_value: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[AssetStatus] = mapped_column(
        Enum(AssetStatus, name="asset_status_enum"),
        nullable=False,
        default=AssetStatus.IDENTIFIED,
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    metadata_: Mapped[dict] = mapped_column(
        "metadata",
        JSON,
        default=dict,
        server_default="{}",
    )

    # Relationships
    domain: Mapped["Domain"] = relationship(back_populates="assets")  # noqa: F821
    threats: Mapped[list["Threat"]] = relationship(back_populates="asset", cascade="all, delete-orphan")  # noqa: F821
    score_history: Mapped[list["ScoreHistory"]] = relationship(back_populates="asset", cascade="all, delete-orphan")  # noqa: F821

    __table_args__ = (
        UniqueConstraint("domain_id", "asset_type", "normalized_value", name="uq_domain_asset_type_value"),
        Index("idx_assets_domain", "domain_id"),
        Index("idx_assets_type", "asset_type"),
        Index("idx_assets_status", "status"),
        Index("idx_assets_source", "source"),
        Index("idx_assets_last_seen", "last_seen_at"),
        Index("idx_assets_normalized", "normalized_value"),
    )

    def __repr__(self) -> str:
        return f"<Asset(id={self.id}, type={self.asset_type}, value={self.value})>"
