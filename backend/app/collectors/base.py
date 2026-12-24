"""Abstract base collector for all OSINT data sources.

Every collector must:
1. Validate external responses through Pydantic (SECURE_CODING.md section 2)
2. Log every API call to api_call_log (audit trail of passive-only activity)
3. Mask API keys in all log messages (SECURE_CODING.md section 3)
"""

import logging
import time
from abc import ABC, abstractmethod

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_call_log import APICallLog
from app.schemas.collector import CollectorResult


class BaseCollector(ABC):
    """Abstract base for all OSINT collectors."""

    source_name: str = "unknown"

    def __init__(
        self,
        http_client: httpx.AsyncClient,
        db_session: AsyncSession,
        target_domain: str = "",
        domain_id: int = 0,
    ):
        self.client = http_client
        self.db = db_session
        self.target_domain = target_domain
        self.domain_id = domain_id
        self.logger = logging.getLogger(f"collector.{self.source_name}")

    @abstractmethod
    async def collect(self) -> CollectorResult:
        """Run data collection. Returns summary of findings."""
        ...

    async def _log_api_call(
        self,
        endpoint: str,
        method: str = "GET",
        request_params: dict | None = None,
        response_status: int | None = None,
        response_size: int | None = None,
        latency_ms: int | None = None,
        error_message: str | None = None,
    ) -> None:
        """Record an API call for legal compliance and audit trail.

        All API calls are logged to prove passive-only activity.
        """
        log_entry = APICallLog(
            source=self.source_name,
            endpoint=endpoint,
            method=method,
            request_params=self._mask_params(request_params or {}),
            response_status=response_status,
            response_size=response_size,
            latency_ms=latency_ms,
            error_message=error_message,
        )
        self.db.add(log_entry)
        await self.db.flush()

    @staticmethod
    def _mask_params(params: dict) -> dict:
        """Mask sensitive values in request parameters before logging."""
        sensitive_keys = {"key", "api_key", "apikey", "token", "secret", "password"}
        masked = {}
        for k, v in params.items():
            if k.lower() in sensitive_keys and isinstance(v, str) and len(v) > 4:
                masked[k] = f"***{v[-4:]}"
            else:
                masked[k] = v
        return masked

    async def _timed_request(
        self,
        method: str,
        url: str,
        **kwargs,
    ) -> httpx.Response:
        """Make an HTTP request and log it for compliance."""
        start = time.monotonic()
        error_msg = None
        response = None
        try:
            response = await self.client.request(method, url, **kwargs)
            return response
        except httpx.HTTPError as exc:
            error_msg = str(exc)
            raise
        finally:
            elapsed_ms = int((time.monotonic() - start) * 1000)
            await self._log_api_call(
                endpoint=url,
                method=method,
                request_params=kwargs.get("params", {}),
                response_status=response.status_code if response else None,
                response_size=len(response.content) if response else None,
                latency_ms=elapsed_ms,
                error_message=error_msg,
            )
