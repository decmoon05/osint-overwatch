"""Threat service — CRUD operations for threat findings."""

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.audit_log import AuditAction, AuditLog
from app.models.incident_note import IncidentNote
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity
from app.models.verification_log import VerificationLog, VerificationResult

# Severity → base deduction range midpoints for recalculation
SEVERITY_BASE_DEDUCTION = {
    ThreatSeverity.CRITICAL: 35,
    ThreatSeverity.HIGH: 22,
    ThreatSeverity.MEDIUM: 8,
}


async def list_threats(
    db: AsyncSession,
    severity: ThreatSeverity | None = None,
    confidence: ThreatConfidence | None = None,
    asset_id: int | None = None,
    unresolved_only: bool = True,
    page: int = 1,
    size: int = 50,
    domain_id: int | None = None,
) -> tuple[list[Threat], int]:
    """List threats with filtering and pagination."""
    query = select(Threat)
    count_query = select(func.count(Threat.id))

    if domain_id is not None:
        query = query.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
        count_query = count_query.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    if severity:
        query = query.where(Threat.severity == severity)
        count_query = count_query.where(Threat.severity == severity)
    if confidence:
        query = query.where(Threat.confidence == confidence)
        count_query = count_query.where(Threat.confidence == confidence)
    if asset_id:
        query = query.where(Threat.asset_id == asset_id)
        count_query = count_query.where(Threat.asset_id == asset_id)
    if unresolved_only:
        query = query.where(Threat.resolved_at.is_(None))
        count_query = count_query.where(Threat.resolved_at.is_(None))

    total = (await db.execute(count_query)).scalar() or 0

    offset = (page - 1) * size
    query = query.order_by(Threat.detected_at.desc()).offset(offset).limit(size)
    threats = (await db.execute(query)).scalars().all()

    return threats, total


async def get_threat(db: AsyncSession, threat_id: int) -> Threat | None:
    """Get a single threat by ID."""
    return (await db.execute(
        select(Threat).where(Threat.id == threat_id)
    )).scalar_one_or_none()


# ── Threat management actions ──


async def _create_audit_log(
    db: AsyncSession,
    *,
    action: AuditAction,
    actor: str,
    target_type: str,
    target_id: int,
    detail: str | None = None,
    before_value: dict | None = None,
    after_value: dict | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    """Create an audit log entry."""
    entry = AuditLog(
        action=action,
        actor=actor,
        target_type=target_type,
        target_id=target_id,
        detail=detail,
        before_value=before_value,
        after_value=after_value,
        ip_address=ip_address,
    )
    db.add(entry)
    return entry


async def resolve_threat(
    db: AsyncSession,
    threat: Threat,
    reason: str,
    actor: str,
    ip_address: str | None = None,
) -> Threat:
    """Resolve a threat — set resolved_at to now."""
    before = {"resolved_at": str(threat.resolved_at) if threat.resolved_at else None}
    threat.resolved_at = datetime.now(timezone.utc)
    after = {"resolved_at": str(threat.resolved_at)}

    await _create_audit_log(
        db,
        action=AuditAction.THREAT_RESOLVE,
        actor=actor,
        target_type="threat",
        target_id=threat.id,
        detail=reason,
        before_value=before,
        after_value=after,
        ip_address=ip_address,
    )
    await db.commit()
    await db.refresh(threat)
    return threat


async def unresolve_threat(
    db: AsyncSession,
    threat: Threat,
    reason: str,
    actor: str,
    ip_address: str | None = None,
) -> Threat:
    """Unresolve a threat — clear resolved_at."""
    before = {"resolved_at": str(threat.resolved_at) if threat.resolved_at else None}
    threat.resolved_at = None
    after = {"resolved_at": None}

    await _create_audit_log(
        db,
        action=AuditAction.THREAT_UNRESOLVE,
        actor=actor,
        target_type="threat",
        target_id=threat.id,
        detail=reason,
        before_value=before,
        after_value=after,
        ip_address=ip_address,
    )
    await db.commit()
    await db.refresh(threat)
    return threat


async def mark_false_positive(
    db: AsyncSession,
    threat: Threat,
    reason: str,
    actor: str,
    ip_address: str | None = None,
) -> Threat:
    """Mark threat as false positive — resolve + add verification log."""
    before = {"resolved_at": str(threat.resolved_at) if threat.resolved_at else None}
    threat.resolved_at = datetime.now(timezone.utc)
    after = {"resolved_at": str(threat.resolved_at)}

    # Add VerificationLog with FALSE_POSITIVE result
    verification = VerificationLog(
        threat_id=threat.id,
        verifier_name=actor,
        result=VerificationResult.FALSE_POSITIVE,
        notes=reason,
    )
    db.add(verification)

    await _create_audit_log(
        db,
        action=AuditAction.THREAT_FALSE_POSITIVE,
        actor=actor,
        target_type="threat",
        target_id=threat.id,
        detail=reason,
        before_value=before,
        after_value=after,
        ip_address=ip_address,
    )
    await db.commit()
    await db.refresh(threat)
    return threat


async def change_severity(
    db: AsyncSession,
    threat: Threat,
    new_severity: ThreatSeverity,
    reason: str,
    actor: str,
    ip_address: str | None = None,
) -> Threat:
    """Change threat severity and recalculate deduction."""
    before = {
        "severity": threat.severity.value,
        "base_deduction": threat.base_deduction,
        "final_deduction": float(threat.final_deduction),
    }

    threat.severity = new_severity
    threat.base_deduction = SEVERITY_BASE_DEDUCTION[new_severity]
    threat.final_deduction = (
        threat.base_deduction
        * float(threat.exploit_multiplier)
        * float(threat.staleness_multiplier)
    )

    after = {
        "severity": threat.severity.value,
        "base_deduction": threat.base_deduction,
        "final_deduction": float(threat.final_deduction),
    }

    await _create_audit_log(
        db,
        action=AuditAction.THREAT_SEVERITY_CHANGE,
        actor=actor,
        target_type="threat",
        target_id=threat.id,
        detail=reason,
        before_value=before,
        after_value=after,
        ip_address=ip_address,
    )
    await db.commit()
    await db.refresh(threat)
    return threat


async def escalate_threat(
    db: AsyncSession,
    threat: Threat,
    reason: str,
    actor: str,
    escalate_to: str | None = None,
    ip_address: str | None = None,
) -> Threat:
    """Escalate a threat — record audit log entry."""
    detail = reason
    if escalate_to:
        detail = f"{reason} (escalated to: {escalate_to})"

    await _create_audit_log(
        db,
        action=AuditAction.THREAT_ESCALATE,
        actor=actor,
        target_type="threat",
        target_id=threat.id,
        detail=detail,
        before_value=None,
        after_value={"escalate_to": escalate_to} if escalate_to else None,
        ip_address=ip_address,
    )
    await db.commit()
    await db.refresh(threat)
    return threat


# ── Incident notes ──


async def list_notes(
    db: AsyncSession,
    threat_id: int,
) -> list[IncidentNote]:
    """List all incident notes for a threat."""
    result = await db.execute(
        select(IncidentNote)
        .where(IncidentNote.threat_id == threat_id)
        .order_by(IncidentNote.created_at.desc())
    )
    return list(result.scalars().all())


async def create_note(
    db: AsyncSession,
    threat_id: int,
    content: str,
    note_type: str,
    author: str,
    ip_address: str | None = None,
) -> IncidentNote:
    """Create an incident note for a threat."""
    note = IncidentNote(
        threat_id=threat_id,
        content=content,
        note_type=note_type,
        author=author,
    )
    db.add(note)
    await db.flush()  # Get the ID before creating audit log

    await _create_audit_log(
        db,
        action=AuditAction.INCIDENT_NOTE_ADD,
        actor=author,
        target_type="threat",
        target_id=threat_id,
        detail=f"Note added ({note_type}): {content[:200]}",
        after_value={"note_id": note.id, "note_type": note_type},
        ip_address=ip_address,
    )
    await db.commit()
    await db.refresh(note)
    return note


async def delete_note(
    db: AsyncSession,
    note: IncidentNote,
    actor: str,
    ip_address: str | None = None,
) -> None:
    """Delete an incident note."""
    await _create_audit_log(
        db,
        action=AuditAction.INCIDENT_NOTE_DELETE,
        actor=actor,
        target_type="threat",
        target_id=note.threat_id,
        detail=f"Note deleted (id={note.id}): {note.content[:200]}",
        before_value={"note_id": note.id, "note_type": note.note_type, "author": note.author},
        ip_address=ip_address,
    )
    await db.delete(note)
    await db.commit()


# ── Audit log queries ──


async def list_audit_logs(
    db: AsyncSession,
    action: AuditAction | None = None,
    target_type: str | None = None,
    actor: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[AuditLog]:
    """List audit log entries with optional filters."""
    query = select(AuditLog)

    if action:
        query = query.where(AuditLog.action == action)
    if target_type:
        query = query.where(AuditLog.target_type == target_type)
    if actor:
        query = query.where(AuditLog.actor == actor)

    query = query.order_by(AuditLog.created_at.desc()).offset(offset).limit(limit)
    result = await db.execute(query)
    return list(result.scalars().all())


async def get_audit_logs_for_threat(
    db: AsyncSession,
    threat_id: int,
) -> list[AuditLog]:
    """Get all audit log entries for a specific threat."""
    result = await db.execute(
        select(AuditLog)
        .where(AuditLog.target_type == "threat", AuditLog.target_id == threat_id)
        .order_by(AuditLog.created_at.desc())
    )
    return list(result.scalars().all())
