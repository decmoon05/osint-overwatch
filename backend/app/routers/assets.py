"""Asset API endpoints — list, get, and stats for discovered assets."""

import math

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.asset import AssetStatus, AssetType
from app.schemas.asset import AssetListParams, AssetResponse, AssetStats
from app.schemas.common import PaginatedResponse, PaginationParams
from app.services import asset_service

router = APIRouter()


@router.get("/assets", response_model=PaginatedResponse)
async def list_assets(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
    asset_type: AssetType | None = None,
    status: AssetStatus | None = None,
    source: str | None = None,
    search: str | None = None,
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """List all discovered assets with optional filtering and pagination."""
    params = AssetListParams(
        asset_type=asset_type,
        status=status,
        source=source,
        search=search,
    )
    pagination = PaginationParams(page=page, size=size)
    assets, total = await asset_service.list_assets(db, params, pagination, domain_id=domain_id)

    return PaginatedResponse(
        total=total,
        page=page,
        size=size,
        pages=math.ceil(total / size) if total > 0 else 0,
        items=[AssetResponse.model_validate(a) for a in assets],
    )


@router.get("/assets/stats", response_model=AssetStats)
async def get_asset_stats(db: AsyncSession = Depends(get_db)):
    """Get aggregate asset statistics by type, status, and source."""
    return await asset_service.get_asset_stats(db)


@router.get("/assets/{asset_id}", response_model=AssetResponse)
async def get_asset(asset_id: int, db: AsyncSession = Depends(get_db)):
    """Get a single asset by ID."""
    asset = await asset_service.get_asset(db, asset_id)
    return AssetResponse.model_validate(asset)
