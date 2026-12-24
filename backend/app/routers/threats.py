"""Threat API endpoints — listing, detail, management actions, and incident notes."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import require_admin
from app.database import get_db
from app.models.incident_note import IncidentNote
from app.models.threat import ThreatConfidence, ThreatSeverity
from app.schemas.common import PaginatedResponse
from app.schemas.threat import (
    EscalateRequest,
    IncidentNoteCreate,
    IncidentNoteResponse,
    SeverityChangeRequest,
    ThreatActionRequest,
    ThreatResponse,
)
from app.services import threat_service

router = APIRouter()


# ── Helper ──


async def _get_threat_or_404(db: AsyncSession, threat_id: int):
    """Fetch threat by ID or raise 404."""
    threat = await threat_service.get_threat(db, threat_id)
    if not threat:
        raise HTTPException(status_code=404, detail="Threat not found")
    return threat


def _client_ip(request: Request) -> str | None:
    """Extract client IP from request."""
    return request.client.host if request.client else None


# ── Existing GET endpoints ──


@router.get("/threats", response_model=PaginatedResponse)
async def list_threats(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
    severity: ThreatSeverity | None = None,
    confidence: ThreatConfidence | None = None,
    asset_id: int | None = None,
    unresolved_only: bool = True,
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    threats, total = await threat_service.list_threats(
        db,
        severity=severity,
        confidence=confidence,
        asset_id=asset_id,
        unresolved_only=unresolved_only,
        page=page,
        size=size,
        domain_id=domain_id,
    )
    pages = (total + size - 1) // size
    return PaginatedResponse(
        total=total,
        page=page,
        size=size,
        pages=pages,
        items=[ThreatResponse.model_validate(t) for t in threats],
    )


@router.get("/threats/{threat_id}", response_model=ThreatResponse)
async def get_threat(
    threat_id: int,
    db: AsyncSession = Depends(get_db),
):
    threat = await _get_threat_or_404(db, threat_id)
    return ThreatResponse.model_validate(threat)


# ── Threat management PATCH endpoints ──


@router.patch(
    "/threats/{threat_id}/resolve",
    response_model=ThreatResponse,
    dependencies=[Depends(require_admin)],
)
async def resolve_threat(
    threat_id: int,
    body: ThreatActionRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Resolve a threat — sets resolved_at to current time. (Admin only)"""
    threat = await _get_threat_or_404(db, threat_id)
    updated = await threat_service.resolve_threat(
        db, threat, body.reason, body.actor, ip_address=_client_ip(request),
    )
    return ThreatResponse.model_validate(updated)


@router.patch(
    "/threats/{threat_id}/unresolve",
    response_model=ThreatResponse,
    dependencies=[Depends(require_admin)],
)
async def unresolve_threat(
    threat_id: int,
    body: ThreatActionRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Unresolve a threat — clears resolved_at. (Admin only)"""
    threat = await _get_threat_or_404(db, threat_id)
    updated = await threat_service.unresolve_threat(
        db, threat, body.reason, body.actor, ip_address=_client_ip(request),
    )
    return ThreatResponse.model_validate(updated)


@router.patch(
    "/threats/{threat_id}/false-positive",
    response_model=ThreatResponse,
    dependencies=[Depends(require_admin)],
)
async def mark_false_positive(
    threat_id: int,
    body: ThreatActionRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Mark threat as false positive — resolves and adds verification log. (Admin only)"""
    threat = await _get_threat_or_404(db, threat_id)
    updated = await threat_service.mark_false_positive(
        db, threat, body.reason, body.actor, ip_address=_client_ip(request),
    )
    return ThreatResponse.model_validate(updated)


@router.patch(
    "/threats/{threat_id}/severity",
    response_model=ThreatResponse,
    dependencies=[Depends(require_admin)],
)
async def change_severity(
    threat_id: int,
    body: SeverityChangeRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Change threat severity and recalculate deduction. (Admin only)"""
    threat = await _get_threat_or_404(db, threat_id)
    updated = await threat_service.change_severity(
        db, threat, body.new_severity, body.reason, body.actor,
        ip_address=_client_ip(request),
    )
    return ThreatResponse.model_validate(updated)


@router.patch(
    "/threats/{threat_id}/escalate",
    response_model=ThreatResponse,
    dependencies=[Depends(require_admin)],
)
async def escalate_threat(
    threat_id: int,
    body: EscalateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Escalate a threat — records audit trail. (Admin only)"""
    threat = await _get_threat_or_404(db, threat_id)
    updated = await threat_service.escalate_threat(
        db, threat, body.reason, body.actor,
        escalate_to=body.escalate_to,
        ip_address=_client_ip(request),
    )
    return ThreatResponse.model_validate(updated)


# ── Incident notes endpoints ──


@router.get(
    "/threats/{threat_id}/notes",
    response_model=list[IncidentNoteResponse],
)
async def list_notes(
    threat_id: int,
    db: AsyncSession = Depends(get_db),
):
    """List all incident notes for a threat."""
    await _get_threat_or_404(db, threat_id)
    notes = await threat_service.list_notes(db, threat_id)
    return [IncidentNoteResponse.model_validate(n) for n in notes]


@router.post(
    "/threats/{threat_id}/notes",
    response_model=IncidentNoteResponse,
    status_code=201,
    dependencies=[Depends(require_admin)],
)
async def create_note(
    threat_id: int,
    body: IncidentNoteCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Create an incident note for a threat. (Admin only)"""
    await _get_threat_or_404(db, threat_id)
    note = await threat_service.create_note(
        db,
        threat_id=threat_id,
        content=body.content,
        note_type=body.note_type.value,
        author=body.author,
        ip_address=_client_ip(request),
    )
    return IncidentNoteResponse.model_validate(note)


@router.delete(
    "/threats/{threat_id}/notes/{note_id}",
    status_code=204,
    dependencies=[Depends(require_admin)],
)
async def delete_note(
    threat_id: int,
    note_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Delete an incident note. (Admin only)"""
    await _get_threat_or_404(db, threat_id)
    result = await db.execute(
        select(IncidentNote).where(
            IncidentNote.id == note_id,
            IncidentNote.threat_id == threat_id,
        )
    )
    note = result.scalar_one_or_none()
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")
    await threat_service.delete_note(
        db, note, actor="admin", ip_address=_client_ip(request),
    )
