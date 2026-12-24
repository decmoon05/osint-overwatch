"""Asset service — business logic for asset CRUD and statistics."""

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.exceptions import AssetNotFoundError
from app.models.asset import Asset, AssetStatus, AssetType
from app.schemas.asset import AssetListParams, AssetStats
from app.schemas.common import PaginationParams


async def get_asset(db: AsyncSession, asset_id: int) -> Asset:
    """Get a single asset by ID."""
    asset = await db.get(Asset, asset_id)
    if not asset:
        raise AssetNotFoundError(asset_id)
    return asset


async def list_assets(
    db: AsyncSession,
    params: AssetListParams,
    pagination: PaginationParams,
    domain_id: int | None = None,
) -> tuple[list[Asset], int]:
    """List assets with optional filtering and pagination."""
    query = select(Asset)

    if domain_id is not None:
        query = query.where(Asset.domain_id == domain_id)
    if params.asset_type:
        query = query.where(Asset.asset_type == params.asset_type)
    if params.status:
        query = query.where(Asset.status == params.status)
    if params.source:
        query = query.where(Asset.source == params.source)
    if params.search:
        query = query.where(Asset.normalized_value.ilike(f"%{params.search}%"))

    # Total count
    count_query = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_query)).scalar() or 0

    # Paginated results
    query = query.order_by(Asset.last_seen_at.desc())
    query = query.offset(pagination.offset).limit(pagination.size)
    result = await db.execute(query)
    assets = list(result.scalars().all())

    return assets, total


async def get_asset_stats(db: AsyncSession) -> AssetStats:
    """Get aggregate asset statistics."""
    # Total count
    total = (await db.execute(select(func.count(Asset.id)))).scalar() or 0

    # Count by type
    type_query = select(Asset.asset_type, func.count(Asset.id)).group_by(Asset.asset_type)
    type_result = await db.execute(type_query)
    by_type = {str(row[0].value): row[1] for row in type_result}

    # Count by status
    status_query = select(Asset.status, func.count(Asset.id)).group_by(Asset.status)
    status_result = await db.execute(status_query)
    by_status = {str(row[0].value): row[1] for row in status_result}

    # Count by source
    source_query = select(Asset.source, func.count(Asset.id)).group_by(Asset.source)
    source_result = await db.execute(source_query)
    by_source = {row[0]: row[1] for row in source_result}

    return AssetStats(
        total=total,
        by_type=by_type,
        by_status=by_status,
        by_source=by_source,
    )
