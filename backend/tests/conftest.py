"""Test fixtures: async DB session, mock httpx client, FastAPI test client."""

import os

# 시험은 .env 없이도 돌아야 하므로 앱을 불러오기 전에 필수 설정을 채운다
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./test.db")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("ADMIN_PASSWORD", "test-only-password")

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.database import get_db
from app.main import app
from app.models import Base
from app.models.domain import Domain, DomainStatus


# Use SQLite for tests (no Docker required for unit tests)
TEST_DATABASE_URL = "sqlite+aiosqlite:///./test.db"

engine = create_async_engine(TEST_DATABASE_URL, echo=False)
TestSession = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    """Create all tables before each test, drop after."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture
async def db_session():
    """Yield a test DB session."""
    async with TestSession() as session:
        # Create default test domain
        domain = Domain(
            name="test.ac.kr",
            display_name="Test University",
            status=DomainStatus.ACTIVE,
        )
        session.add(domain)
        await session.flush()
        yield session


@pytest_asyncio.fixture
async def test_domain(db_session: AsyncSession) -> Domain:
    """Return the default test domain."""
    from sqlalchemy import select
    result = await db_session.execute(select(Domain).limit(1))
    return result.scalar_one()


@pytest_asyncio.fixture
async def api_client(db_session: AsyncSession):
    """FastAPI test client with overridden DB dependency."""

    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def admin_client(db_session: AsyncSession):
    """FastAPI test client authenticated as admin."""

    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Login to get admin token
        from app.config import settings
        resp = await client.post("/api/v1/auth/login", json={"password": settings.admin_password})
        token = resp.json()["token"]
        client.headers["X-Admin-Token"] = token
        yield client
    app.dependency_overrides.clear()
