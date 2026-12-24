"""Domain model — target domains for OSINT monitoring."""

import enum

from sqlalchemy import Enum, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin


class DomainStatus(str, enum.Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    ARCHIVED = "archived"


class Domain(TimestampMixin, Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[DomainStatus] = mapped_column(
        Enum(DomainStatus, name="domain_status_enum", values_callable=lambda e: [x.value for x in e]),
        nullable=False,
        default=DomainStatus.ACTIVE,
    )
    schedule_config: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")
    metadata_: Mapped[dict] = mapped_column("metadata", JSON, default=dict, server_default="{}")

    # Relationships
    assets: Mapped[list["Asset"]] = relationship(back_populates="domain", cascade="all, delete-orphan")  # noqa: F821

    __table_args__ = (
        UniqueConstraint("name", name="uq_domain_name"),
    )

    def __repr__(self) -> str:
        return f"<Domain(id={self.id}, name={self.name})>"
