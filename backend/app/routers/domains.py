"""Domain API endpoints — CRUD for monitoring domains."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import require_admin
from app.database import get_db
from app.schemas.domain import DomainCreate, DomainResponse, DomainUpdate
from app.services import domain_service

router = APIRouter()


@router.get("/domains", response_model=list[DomainResponse])
async def list_domains(db: AsyncSession = Depends(get_db)):
    """List all monitoring domains."""
    domains = await domain_service.list_domains(db)
    return [DomainResponse.model_validate(d) for d in domains]


@router.post(
    "/domains",
    response_model=DomainResponse,
    status_code=201,
    dependencies=[Depends(require_admin)],
)
async def create_domain(
    body: DomainCreate,
    db: AsyncSession = Depends(get_db),
):
    """Create a new monitoring domain. (Admin only)"""
    domain = await domain_service.create_domain(db, body)
    return DomainResponse.model_validate(domain)


@router.get("/domains/{domain_id}", response_model=DomainResponse)
async def get_domain(domain_id: int, db: AsyncSession = Depends(get_db)):
    """Get a single domain by ID."""
    domain = await domain_service.get_domain(db, domain_id)
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found")
    return DomainResponse.model_validate(domain)


@router.patch(
    "/domains/{domain_id}",
    response_model=DomainResponse,
    dependencies=[Depends(require_admin)],
)
async def update_domain(
    domain_id: int,
    body: DomainUpdate,
    db: AsyncSession = Depends(get_db),
):
    """Update a monitoring domain. (Admin only)"""
    domain = await domain_service.get_domain(db, domain_id)
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found")
    updated = await domain_service.update_domain(db, domain, body)
    return DomainResponse.model_validate(updated)


@router.delete(
    "/domains/{domain_id}",
    status_code=204,
    dependencies=[Depends(require_admin)],
)
async def delete_domain(
    domain_id: int,
    db: AsyncSession = Depends(get_db),
):
    """Delete a monitoring domain and cascade to assets. (Admin only)"""
    domain = await domain_service.get_domain(db, domain_id)
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found")
    await domain_service.delete_domain(db, domain)
