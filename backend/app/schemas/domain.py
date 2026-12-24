"""Pydantic schemas for Domain CRUD operations."""

from datetime import datetime

from pydantic import BaseModel, Field

from app.models.domain import DomainStatus


class DomainCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    display_name: str = Field(..., min_length=1, max_length=255)


class DomainUpdate(BaseModel):
    display_name: str | None = None
    status: DomainStatus | None = None
    schedule_config: dict | None = None
    metadata_: dict | None = Field(default=None, alias="metadata_")


class DomainResponse(BaseModel):
    id: int
    name: str
    display_name: str
    status: DomainStatus
    schedule_config: dict
    metadata_: dict = Field(alias="metadata_")
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True, "populate_by_name": True}
