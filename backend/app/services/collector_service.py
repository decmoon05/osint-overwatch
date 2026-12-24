"""Collector service — orchestrates OSINT collector runs."""

import logging

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.collectors.abuseipdb import AbuseIPDBCollector
from app.collectors.censys import CensysCollector
from app.collectors.crtsh import CrtshCollector
from app.collectors.github_search import GithubSearchCollector
from app.collectors.google_dork import GoogleDorkCollector
from app.collectors.shodan import ShodanCollector
from app.collectors.whois_krnic import WhoisKrnicCollector
from app.exceptions import CollectorError
from app.schemas.collector import CollectorResult

logger = logging.getLogger(__name__)

# Registry of available collectors
COLLECTOR_REGISTRY = {
    "crtsh": CrtshCollector,
    "whois_krnic": WhoisKrnicCollector,
    "shodan": ShodanCollector,
    "censys": CensysCollector,
    "github_search": GithubSearchCollector,
    "google_dork": GoogleDorkCollector,
    "abuseipdb": AbuseIPDBCollector,
}


async def run_collector(
    source: str,
    http_client: httpx.AsyncClient,
    db: AsyncSession,
    target_domain: str = "",
    domain_id: int = 0,
) -> CollectorResult:
    """Run a specific collector by source name."""
    collector_class = COLLECTOR_REGISTRY.get(source)
    if not collector_class:
        raise CollectorError(
            source=source,
            message=f"Unknown collector: {source}. Available: {list(COLLECTOR_REGISTRY.keys())}",
        )

    collector = collector_class(
        http_client=http_client,
        db_session=db,
        target_domain=target_domain,
        domain_id=domain_id,
    )
    logger.info("Starting collector: %s", source)

    result = await collector.collect()

    logger.info(
        "Collector %s finished: new=%d, updated=%d, errors=%d, duration=%.1fs",
        source, result.new_assets, result.updated_assets, result.errors, result.duration_seconds,
    )
    return result


def list_collectors() -> list[dict]:
    """List all available collectors."""
    return [
        {"source": name, "class": cls.__name__, "description": cls.__doc__ or ""}
        for name, cls in COLLECTOR_REGISTRY.items()
    ]
