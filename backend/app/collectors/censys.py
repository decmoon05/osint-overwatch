"""Censys collector — enriches known IP assets via Censys Platform API v3.

Looks up existing IP_ADDRESS assets (discovered by other collectors like Shodan,
crt.sh) against the Censys Platform API to add service/port details, geolocation,
and AS information. Free tier supports host lookup only (not search queries).

Uses: GET /v3/global/asset/host/{ip} or POST /v3/global/asset/host (bulk).
Auth: Bearer token (Personal Access Token).
Limits: 250 queries/month on free tier.
"""

import logging
import time

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.collectors.base import BaseCollector
from app.config import settings
from app.models.asset import Asset, AssetType
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity
from app.schemas.collector import CollectorResult

logger = logging.getLogger(__name__)

# Max IPs per bulk request (API limit)
BULK_BATCH_SIZE = 100
# Max total IPs per collection run (conserve free-tier quota: 250/month)
MAX_IPS_PER_RUN = 100


class CensysCollector(BaseCollector):
    """Enrich known IP assets with Censys host intelligence."""

    source_name = "censys"
    CENSYS_API = "https://api.platform.censys.io/v3"

    def __init__(self, http_client: httpx.AsyncClient, db_session: AsyncSession, **kwargs):
        super().__init__(http_client, db_session, **kwargs)

    async def collect(self) -> CollectorResult:
        start_time = time.monotonic()

        if not settings.censys_api_token:
            return CollectorResult(
                source=self.source_name,
                errors=1,
                duration_seconds=time.monotonic() - start_time,
                message="CENSYS_API_TOKEN not configured — skipping",
            )

        # Get existing IP assets from DB (discovered by other collectors)
        ip_assets = await self._get_ip_assets()
        if not ip_assets:
            return CollectorResult(
                source=self.source_name,
                duration_seconds=time.monotonic() - start_time,
                message="No IP assets to enrich",
            )

        # Limit to conserve quota
        ip_assets = ip_assets[:MAX_IPS_PER_RUN]

        enriched = 0
        new_threats = 0
        errors = 0

        # Process in bulk batches
        for i in range(0, len(ip_assets), BULK_BATCH_SIZE):
            batch = ip_assets[i : i + BULK_BATCH_SIZE]
            try:
                results = await self._bulk_lookup([a.normalized_value for a in batch])
                for asset in batch:
                    host_data = results.get(asset.normalized_value)
                    if not host_data:
                        continue
                    e, t = await self._enrich_asset(asset, host_data)
                    enriched += e
                    new_threats += t
            except httpx.HTTPStatusError as exc:
                self.logger.error("Censys bulk lookup failed: %s %s", exc.response.status_code, exc.response.text[:200])
                errors += 1
            except httpx.HTTPError as exc:
                self.logger.error("Censys bulk lookup failed: %s", exc)
                errors += 1

        await self.db.commit()
        duration = time.monotonic() - start_time

        return CollectorResult(
            source=self.source_name,
            updated_assets=enriched,
            errors=errors,
            duration_seconds=duration,
            message=f"Enriched {enriched} IPs, {new_threats} confidence upgrades",
        )

    async def _get_ip_assets(self) -> list[Asset]:
        """Fetch all IP_ADDRESS assets from DB."""
        result = await self.db.execute(
            select(Asset).where(
                Asset.domain_id == self.domain_id,
                Asset.asset_type == AssetType.IP_ADDRESS,
            )
        )
        return list(result.scalars().all())

    async def _bulk_lookup(self, ips: list[str]) -> dict:
        """Bulk host lookup via POST /v3/global/asset/host.

        Returns dict mapping IP → host data.
        """
        resp = await self._timed_request(
            "POST",
            f"{self.CENSYS_API}/global/asset/host",
            headers={
                "Authorization": f"Bearer {settings.censys_api_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json={"host_ids": ips},
        )
        resp.raise_for_status()
        data = resp.json()

        result = {}
        raw_result = data.get("result", [])
        # API returns list for bulk, dict for single
        resources = raw_result if isinstance(raw_result, list) else [raw_result]
        for item in resources:
            resource = item.get("resource", item) if isinstance(item, dict) else {}
            ip = resource.get("ip")
            if ip:
                result[ip] = resource
        return result

    async def _enrich_asset(self, asset: Asset, host_data: dict) -> tuple[int, int]:
        """Enrich a single asset with Censys host data.

        Returns (enriched_count, new_threat_count).
        """
        enriched = 0
        new_threats = 0

        # Extract services
        services = []
        for svc in host_data.get("services", []):
            services.append({
                "port": svc.get("port"),
                "protocol": svc.get("protocol"),
                "transport": svc.get("transport_protocol"),
            })

        # Extract location
        location = host_data.get("location", {})
        geo = {
            "country": location.get("country"),
            "country_code": location.get("country_code"),
            "city": location.get("city"),
        }

        # Extract AS info
        asn_info = host_data.get("autonomous_system", {})
        as_data = {
            "asn": asn_info.get("asn"),
            "as_name": asn_info.get("description"),
        }

        # Update asset metadata
        meta = dict(asset.metadata_ or {})
        meta["censys_services"] = services
        meta["censys_geo"] = geo
        meta["censys_as"] = as_data
        meta["censys_last_enriched"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        asset.metadata_ = meta
        enriched = 1

        # Cross-reference: if Shodan found unconfirmed threats for this IP,
        # upgrade confidence since Censys also sees services on it
        existing_threats = (await self.db.execute(
            select(Threat).where(
                Threat.asset_id == asset.id,
                Threat.source == "shodan",
                Threat.confidence == ThreatConfidence.UNCONFIRMED,
                Threat.resolved_at.is_(None),
            )
        )).scalars().all()

        for threat in existing_threats:
            threat.confidence = ThreatConfidence.CONFIRMED
            new_threats += 1

        return enriched, new_threats
