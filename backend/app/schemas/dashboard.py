"""Dashboard response schemas."""

from datetime import datetime

from pydantic import BaseModel


class DashboardSummary(BaseModel):
    overall_score: int
    grade: str
    traffic_light: str
    total_assets: int
    unresolved_threats: int
    new_subdomains_24h: int
    threat_count_by_severity: dict[str, int]


class ScoreHistoryEntry(BaseModel):
    asset_id: int | None = None
    score: int
    threat_count: int
    calculated_at: datetime | None = None

    model_config = {"from_attributes": True}


class ThreatMapSource(BaseModel):
    ip: str
    lat: float
    lng: float
    severity: str
    source: str
    country: str
    title: str


class ThreatMapData(BaseModel):
    campus: dict[str, float]
    threats: list[ThreatMapSource]
