"""Pydantic schemas for audit log API responses."""

from datetime import datetime

from pydantic import BaseModel

from app.models.audit_log import AuditAction


class AuditLogResponse(BaseModel):
    """Response schema for audit log entries."""
    id: int
    action: AuditAction
    actor: str
    target_type: str | None = None
    target_id: int | None = None
    detail: str | None = None
    before_value: dict | None = None
    after_value: dict | None = None
    ip_address: str | None = None
    created_at: datetime

    model_config = {"from_attributes": True}
