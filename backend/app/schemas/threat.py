"""Pydantic schemas for threat API requests and responses."""

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

from app.models.threat import ThreatConfidence, ThreatSeverity


class ThreatResponse(BaseModel):
    id: int
    asset_id: int
    title: str
    description: str | None = None
    severity: ThreatSeverity
    base_deduction: int
    exploit_multiplier: float
    staleness_multiplier: float
    final_deduction: float
    confidence: ThreatConfidence
    source: str
    cve_id: str | None = None
    source_data: dict | None = None
    detected_at: datetime
    resolved_at: datetime | None = None

    model_config = {"from_attributes": True}


# ── Threat action request schemas ──


class ThreatActionRequest(BaseModel):
    """Common request body for resolve/unresolve/false-positive/escalate."""
    reason: str = Field(..., min_length=1, max_length=2000)
    actor: str = Field(default="admin", min_length=1, max_length=100)


class SeverityChangeRequest(BaseModel):
    """Request body for severity change."""
    new_severity: ThreatSeverity
    reason: str = Field(..., min_length=1, max_length=2000)
    actor: str = Field(default="admin", min_length=1, max_length=100)


class EscalateRequest(BaseModel):
    """Request body for threat escalation."""
    reason: str = Field(..., min_length=1, max_length=2000)
    actor: str = Field(default="admin", min_length=1, max_length=100)
    escalate_to: str | None = Field(default=None, max_length=200)


# ── Incident note schemas ──


class NoteType(str, Enum):
    ANALYSIS = "analysis"
    REMEDIATION = "remediation"
    ESCALATION = "escalation"
    OBSERVATION = "observation"


class IncidentNoteCreate(BaseModel):
    """Request body for creating an incident note."""
    content: str = Field(..., min_length=1, max_length=10000)
    note_type: NoteType = Field(default=NoteType.ANALYSIS)
    author: str = Field(default="admin", min_length=1, max_length=100)


class IncidentNoteResponse(BaseModel):
    """Response schema for incident notes."""
    id: int
    threat_id: int
    author: str
    content: str
    note_type: str
    created_at: datetime

    model_config = {"from_attributes": True}
