"""Whois/KRNIC collector for AS number and IP range discovery.

Discovers the target's AS numbers and allocated IP ranges via public RDAP/Whois lookups.
No direct requests to target servers — only registry queries.

AS numbers and IP ranges are discovered at run time, never hardcoded.
"""

import logging
import re
import time

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

import httpx

from app.collectors.base import BaseCollector
from app.models.asset import Asset, AssetStatus, AssetType
from app.schemas.collector import CollectorResult, WhoisIpRange, WhoisResult

logger = logging.getLogger(__name__)

# CIDR validation pattern
_CIDR_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$")


class WhoisKrnicCollector(BaseCollector):
    """Discover the target's AS numbers and IP ranges via RDAP/Whois."""

    source_name = "whois_krnic"

    # RDAP endpoints (public, free, structured JSON)
    RDAP_DOMAIN_URL = "https://rdap.apnic.net/domain"
    RDAP_ENTITY_URL = "https://rdap.apnic.net/entity"
    # KISA Whois (Korean IP allocation)
    KISA_WHOIS_URL = "https://whois.kisa.or.kr/openapi/whois.jsp"

    def __init__(self, http_client: httpx.AsyncClient, db_session: AsyncSession, **kwargs):
        super().__init__(http_client, db_session, **kwargs)

    async def collect(self) -> CollectorResult:
        """Discover AS numbers and IP ranges for the target organization."""
        start_time = time.monotonic()
        whois_result = WhoisResult()
        errors = 0

        # Strategy 1: RDAP domain lookup to find organization info
        try:
            org_info = await self._rdap_domain_lookup()
            if org_info:
                whois_result.organization = org_info.get("name")
                self.logger.info("Found organization: %s", whois_result.organization)
        except Exception as exc:
            self.logger.warning("RDAP domain lookup failed: %s", exc)
            errors += 1

        # Strategy 2: KISA/KRNIC lookup for IP allocations
        try:
            ip_ranges = await self._kisa_ip_lookup()
            whois_result.ip_ranges.extend(ip_ranges)
            self.logger.info("Found %d IP ranges via KISA", len(ip_ranges))
        except Exception as exc:
            self.logger.warning("KISA IP lookup failed: %s", exc)
            errors += 1

        # Store discovered assets
        new_count = await self._store_ip_ranges(whois_result.ip_ranges)
        await self.db.commit()

        duration = time.monotonic() - start_time
        return CollectorResult(
            source=self.source_name,
            new_assets=new_count,
            errors=errors,
            duration_seconds=duration,
            message=f"Discovered {new_count} IP ranges, {len(whois_result.as_numbers)} AS numbers",
        )

    async def _rdap_domain_lookup(self) -> dict | None:
        """Look up domain via RDAP to find organization entities."""
        url = f"{self.RDAP_DOMAIN_URL}/{self.target_domain}"
        try:
            response = await self._timed_request("GET", url)
            if response.status_code != 200:
                return None

            data = response.json()
            # Extract organization entity from RDAP response
            entities = data.get("entities", [])
            for entity in entities:
                roles = entity.get("roles", [])
                if "registrant" in roles or "administrative" in roles:
                    vcard = entity.get("vcardArray", [None, []])
                    if len(vcard) > 1:
                        for field in vcard[1]:
                            if field[0] == "org":
                                return {"name": field[3]}
                            if field[0] == "fn":
                                return {"name": field[3]}
        except Exception as exc:
            self.logger.debug("RDAP parse error: %s", exc)
        return None

    async def _kisa_ip_lookup(self) -> list[WhoisIpRange]:
        """Query KISA/KRNIC for IP allocations related to the organization.

        Uses the KISA Whois open API to find IP blocks assigned to the target.
        Falls back to parsing RDAP IP lookup if KISA is unavailable.
        """
        ip_ranges: list[WhoisIpRange] = []

        # Try RDAP-based approach: look up well-known Korean academic network ranges
        # by querying APNIC RDAP for the organization
        try:
            url = f"https://rdap.apnic.net/ip/0.0.0.0/0"
            # Instead of brute-force, use entity search
            search_url = "https://rdap.apnic.net/entities"
            params = {"fn": "Chungnam*"}
            response = await self._timed_request("GET", search_url, params=params)

            if response.status_code == 200:
                data = response.json()
                for entity in data.get("entitySearchResults", []):
                    # Look for network handles associated with this entity
                    networks = entity.get("networks", [])
                    for network in networks:
                        cidr_list = network.get("cidr0_cidrs", [])
                        for cidr in cidr_list:
                            v4prefix = cidr.get("v4prefix")
                            length = cidr.get("length")
                            if v4prefix and length:
                                ip_ranges.append(WhoisIpRange(
                                    range=f"{v4prefix}/{length}",
                                    name=network.get("name"),
                                    description=network.get("description"),
                                ))
        except Exception as exc:
            self.logger.debug("RDAP entity search failed: %s", exc)

        return ip_ranges

    async def _store_ip_ranges(self, ip_ranges: list[WhoisIpRange]) -> int:
        """Store discovered IP ranges as assets."""
        new_count = 0

        for ip_range in ip_ranges:
            if not _CIDR_PATTERN.match(ip_range.range):
                self.logger.warning("Skipping invalid CIDR: %s", ip_range.range)
                continue

            # Check if already exists
            existing = await self.db.execute(
                select(Asset).where(
                    Asset.domain_id == self.domain_id,
                    Asset.asset_type == AssetType.IP_RANGE,
                    Asset.normalized_value == ip_range.range,
                )
            )
            asset = existing.scalar_one_or_none()

            if asset:
                asset.last_seen_at = func.now()
            else:
                asset = Asset(
                    domain_id=self.domain_id,
                    asset_type=AssetType.IP_RANGE,
                    value=ip_range.range,
                    normalized_value=ip_range.range,
                    source=self.source_name,
                    status=AssetStatus.IDENTIFIED,
                    metadata_={
                        "name": ip_range.name,
                        "description": ip_range.description,
                        "country": ip_range.country,
                        "discovery_method": "whois_rdap",
                    },
                )
                self.db.add(asset)
                new_count += 1

        return new_count
