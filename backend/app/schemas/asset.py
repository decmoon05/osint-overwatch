"""Pydantic schemas for asset API requests and responses."""

from datetime import datetime

from pydantic import BaseModel, Field

from app.models.asset import AssetStatus, AssetType


class AssetResponse(BaseModel):
    id: int
    asset_type: AssetType
    value: str
    normalized_value: str
    source: str
    status: AssetStatus
    first_seen_at: datetime
    last_seen_at: datetime
    metadata_: dict = Field(default={}, alias="metadata_")
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True, "populate_by_name": True}


class AssetListParams(BaseModel):
    asset_type: AssetType | None = None
    status: AssetStatus | None = None
    source: str | None = None
    search: str | None = None


class AssetStats(BaseModel):
    total: int
    by_type: dict[str, int]
    by_status: dict[str, int]
    by_source: dict[str, int]
