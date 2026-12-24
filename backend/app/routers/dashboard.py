"""Dashboard API endpoints — provides aggregated data for frontend."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import require_admin
from app.database import get_db
from app.services import dashboard_service, scoring_service

router = APIRouter()


@router.get("/dashboard/summary")
async def get_summary(
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    return await dashboard_service.get_dashboard_summary(db, domain_id=domain_id)


@router.get("/dashboard/score-history")
async def get_score_history(
    days: int = Query(default=7, ge=1, le=90),
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    return await dashboard_service.get_score_history(db, days, domain_id=domain_id)


@router.get("/dashboard/top-vulnerable")
async def get_top_vulnerable(
    limit: int = Query(default=5, ge=1, le=20),
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    return await dashboard_service.get_top_vulnerable_assets(db, limit, domain_id=domain_id)


@router.get("/dashboard/threat-map")
async def get_threat_map(
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    return await dashboard_service.get_threat_map_data(db, domain_id=domain_id)


@router.get("/dashboard/score-breakdown")
async def get_score_breakdown(
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    return await scoring_service.get_score_breakdown(db, domain_id=domain_id)


@router.post("/dashboard/recalculate", dependencies=[Depends(require_admin)])
async def recalculate_scores(
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Recalculate all asset scores. (Admin only)"""
    return await scoring_service.recalculate_all_scores(db, domain_id=domain_id)
