"""Collector API endpoints — trigger and monitor OSINT data collection."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import require_admin
from app.database import get_db
from app.models.domain import Domain
from app.schemas.collector import CollectorResult
from app.services import collector_service
from app.services.nvd_enrichment_service import enrich_threats
from app.services.threat_validation_service import validate_threats

router = APIRouter()


@router.get("/collectors")
async def list_collectors():
    """List all available OSINT collectors."""
    return collector_service.list_collectors()


@router.post(
    "/collectors/run",
    response_model=CollectorResult,
    dependencies=[Depends(require_admin)],
)
async def run_collector(
    source: str,
    domain_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Trigger a specific collector to run immediately. (Admin only)

    Available sources: crtsh, whois_krnic, shodan, censys, github_search, google_dork, abuseipdb
    """
    # Look up domain to get the target_domain name
    domain = (await db.execute(
        select(Domain).where(Domain.id == domain_id)
    )).scalar_one_or_none()
    if not domain:
        raise HTTPException(status_code=404, detail=f"Domain {domain_id} not found")

    http_client = request.app.state.http_client
    result = await collector_service.run_collector(
        source=source,
        http_client=http_client,
        db=db,
        target_domain=domain.name,
        domain_id=domain.id,
    )
    return result


@router.post("/collectors/enrich", dependencies=[Depends(require_admin)])
async def enrich_cve_threats(
    background_tasks: BackgroundTasks,
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """NVD API로 CVE 위협 상세 정보 보강. (Admin only)

    Shodan 등 수집기가 CVE ID만 저장한 위협에 CVSS 점수, 설명, 소프트웨어 정보를 추가.
    백그라운드에서 실행되며, NVD rate limit(0.7초/건) 때문에 시간이 걸릴 수 있음.
    domain_id가 지정되면 해당 도메인의 위협만 보강.
    """
    result = await enrich_threats(db, domain_id=domain_id)
    return {"status": "completed", **result}


@router.post("/collectors/validate", dependencies=[Depends(require_admin)])
async def validate_threat_confidence(
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """논문 기반 교차 소스 검증 + 3-tier 분류 + 오탐 자동 격리. (Admin only)

    가산 모델: S = Base + Source_Weight + Cross_Source + Evidence - Penalty
    3-tier: High(>=70, 확인됨) / Medium(40~69, 모니터링) / Low(<40, 자동 격리)
    Silver-label: FP proxy 매칭 + score < 20 → 자동 resolved 처리.
    """
    result = await validate_threats(db, domain_id=domain_id)
    return {"status": "completed", **result}
