"""FastAPI application factory with lifespan management."""

from contextlib import asynccontextmanager

import httpx
import redis.asyncio as aioredis
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.config import settings
from app.core.logging import setup_logging
from app.core.rate_limiter import limiter
from app.exceptions import register_exception_handlers
from app.routers import assets, audit, auth, collectors, cve, dashboard, domains, health, reports, scheduler, search, threats


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifecycle: startup and shutdown."""
    setup_logging(settings.log_level)
    # Shared httpx client — reuses TCP connections (SECURE_CODING.md section 4: timeout + SSL)
    async with httpx.AsyncClient(timeout=settings.http_timeout) as http_client:
        app.state.http_client = http_client
        # Shared Redis connection pool — reused by health checks and future features
        redis_pool = aioredis.from_url(settings.redis_url)
        app.state.redis = redis_pool
        # Start background scheduler if enabled
        if settings.scheduler_enabled:
            from app.scheduler import scheduler as bg_scheduler, setup_scheduler
            await setup_scheduler()
            bg_scheduler.start()
        try:
            yield
        finally:
            if settings.scheduler_enabled:
                bg_scheduler.shutdown(wait=False)
            await redis_pool.aclose()


app = FastAPI(
    title="OSINT Overwatch API",
    description="Multi-domain OSINT security monitoring platform",
    version="0.1.0",
    lifespan=lifespan,
)

# Rate limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS — explicit origins only (SECURE_CODING.md section 6.1)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Admin-Token"],
)

# Custom exception handlers (SECURE_CODING.md section 5)
register_exception_handlers(app)

# Routers
app.include_router(domains.router, prefix="/api/v1", tags=["domains"])
app.include_router(health.router, prefix="/api/v1", tags=["health"])
app.include_router(assets.router, prefix="/api/v1", tags=["assets"])
app.include_router(collectors.router, prefix="/api/v1", tags=["collectors"])
app.include_router(threats.router, prefix="/api/v1", tags=["threats"])
app.include_router(dashboard.router, prefix="/api/v1", tags=["dashboard"])
app.include_router(scheduler.router, prefix="/api/v1", tags=["scheduler"])
app.include_router(reports.router, prefix="/api/v1", tags=["reports"])
app.include_router(search.router, prefix="/api/v1", tags=["search"])
app.include_router(audit.router, prefix="/api/v1", tags=["audit"])
app.include_router(auth.router)
app.include_router(cve.router)
