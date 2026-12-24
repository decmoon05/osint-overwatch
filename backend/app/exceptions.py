"""Custom exception handlers for FastAPI.

Per SECURE_CODING.md section 5: Never expose tracebacks or internal variable
names to users. Log full details internally, return generic messages externally.
"""

import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)


class CollectorError(Exception):
    """Raised when an OSINT collector encounters an error."""

    def __init__(self, source: str, message: str):
        self.source = source
        self.message = message
        super().__init__(f"[{source}] {message}")


class AssetNotFoundError(Exception):
    """Raised when a requested asset does not exist."""

    def __init__(self, asset_id: int):
        self.asset_id = asset_id
        super().__init__(f"Asset {asset_id} not found")


def register_exception_handlers(app: FastAPI) -> None:
    """Register custom exception handlers on the FastAPI app."""

    @app.exception_handler(AssetNotFoundError)
    async def asset_not_found_handler(request: Request, exc: AssetNotFoundError):
        return JSONResponse(status_code=404, content={"detail": "Asset not found"})

    @app.exception_handler(CollectorError)
    async def collector_error_handler(request: Request, exc: CollectorError):
        logger.error("Collector error: %s", exc, exc_info=True)
        return JSONResponse(
            status_code=502,
            content={"detail": f"Collection from {exc.source} failed"},
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception):
        # Log full traceback internally, return generic message to client
        logger.error("Unhandled error: %s", exc, exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )
