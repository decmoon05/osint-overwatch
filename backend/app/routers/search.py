"""Unified search endpoint — searches across threats and assets."""

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.asset import Asset
from app.models.threat import Threat
from app.schemas.asset import AssetResponse
from app.schemas.threat import ThreatResponse

router = APIRouter()


class SearchResponse(BaseModel):
    threats: list[ThreatResponse]
    assets: list[AssetResponse]


@router.get("/search", response_model=SearchResponse)
async def unified_search(
    q: str = Query(..., min_length=1, max_length=200),
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Search across threats (title, description, cve_id) and assets (value)."""
    pattern = f"%{q}%"

    # Search threats
    threat_stmt = (
        select(Threat)
        .where(
            Threat.title.ilike(pattern)
            | Threat.description.ilike(pattern)
            | Threat.cve_id.ilike(pattern)
        )
        .order_by(Threat.detected_at.desc())
        .limit(5)
    )
    if domain_id is not None:
        threat_stmt = threat_stmt.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    threat_result = await db.execute(threat_stmt)
    threats = [ThreatResponse.model_validate(t) for t in threat_result.scalars().all()]

    # Search assets
    asset_stmt = (
        select(Asset)
        .where(Asset.value.ilike(pattern))
        .order_by(Asset.last_seen_at.desc())
        .limit(5)
    )
    if domain_id is not None:
        asset_stmt = asset_stmt.where(Asset.domain_id == domain_id)
    asset_result = await db.execute(asset_stmt)
    assets = [AssetResponse.model_validate(a) for a in asset_result.scalars().all()]

    return SearchResponse(threats=threats, assets=assets)
