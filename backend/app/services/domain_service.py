"""Domain service — CRUD operations for monitoring domains."""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.domain import Domain
from app.schemas.domain import DomainCreate, DomainUpdate


async def list_domains(db: AsyncSession) -> list[Domain]:
    """List all domains."""
    result = await db.execute(select(Domain).order_by(Domain.id))
    return list(result.scalars().all())


async def get_domain(db: AsyncSession, domain_id: int) -> Domain | None:
    """Get a single domain by ID."""
    return await db.get(Domain, domain_id)


async def create_domain(db: AsyncSession, data: DomainCreate) -> Domain:
    """Create a new domain."""
    domain = Domain(
        name=data.name,
        display_name=data.display_name,
    )
    db.add(domain)
    await db.commit()
    await db.refresh(domain)
    return domain


async def update_domain(db: AsyncSession, domain: Domain, data: DomainUpdate) -> Domain:
    """Update an existing domain."""
    update_data = data.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(domain, field, value)
    await db.commit()
    await db.refresh(domain)
    return domain


async def delete_domain(db: AsyncSession, domain: Domain) -> None:
    """Delete a domain (cascades to assets)."""
    await db.delete(domain)
    await db.commit()
