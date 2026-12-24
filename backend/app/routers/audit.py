"""Audit log API endpoints — read-only access to system audit trail."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.audit_log import AuditAction
from app.schemas.audit import AuditLogResponse
from app.services import threat_service

router = APIRouter()


@router.get("/audit-log", response_model=list[AuditLogResponse])
async def list_audit_logs(
    action: AuditAction | None = None,
    target_type: str | None = None,
    actor: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    """List audit log entries with optional filters, newest first."""
    entries = await threat_service.list_audit_logs(
        db,
        action=action,
        target_type=target_type,
        actor=actor,
        limit=limit,
        offset=offset,
    )
    return [AuditLogResponse.model_validate(e) for e in entries]


@router.get(
    "/audit-log/threat/{threat_id}",
    response_model=list[AuditLogResponse],
)
async def get_audit_logs_for_threat(
    threat_id: int,
    db: AsyncSession = Depends(get_db),
):
    """Get all audit log entries for a specific threat."""
    entries = await threat_service.get_audit_logs_for_threat(db, threat_id)
    return [AuditLogResponse.model_validate(e) for e in entries]
