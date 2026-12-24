"""crt.sh Certificate Transparency log collector.

Primary Phase 1 data source for subdomain enumeration.
Free, unlimited queries. No API key required.

First source to run: other collectors build on the subdomains found here.
"""

import logging
import re
import time

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

import httpx

from app.collectors.base import BaseCollector
from app.models.asset import Asset, AssetStatus, AssetType
from app.schemas.collector import CollectorResult, CrtshEntry

logger = logging.getLogger(__name__)

# Domain validation: only accept subdomains of the target domain
_DOMAIN_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$")


class CrtshCollector(BaseCollector):
    """Collect subdomains from crt.sh Certificate Transparency logs."""

    source_name = "crtsh"
    CRTSH_URL = "https://crt.sh/"

    def __init__(self, http_client: httpx.AsyncClient, db_session: AsyncSession, **kwargs):
        super().__init__(http_client, db_session, **kwargs)

    async def collect(self) -> CollectorResult:
        """Query crt.sh for all certificates matching *.target_domain."""
        start_time = time.monotonic()

        # 1. Query crt.sh JSON API
        params = {"q": f"%.{self.target_domain}", "output": "json"}
        try:
            response = await self._timed_request("GET", self.CRTSH_URL, params=params)
            response.raise_for_status()
        except httpx.HTTPError as exc:
            return CollectorResult(
                source=self.source_name,
                errors=1,
                duration_seconds=time.monotonic() - start_time,
                message=f"crt.sh request failed: {exc}",
            )

        # 2. Parse and validate response with Pydantic
        raw_data = response.json()
        if not isinstance(raw_data, list):
            return CollectorResult(
                source=self.source_name,
                errors=1,
                duration_seconds=time.monotonic() - start_time,
                message="Unexpected response format from crt.sh",
            )

        entries: list[CrtshEntry] = []
        for item in raw_data:
            try:
                entries.append(CrtshEntry.model_validate(item))
            except Exception:
                continue  # Skip entries that fail validation

        # 3. Extract and normalize unique domains
        domains = self._extract_domains(entries)
        self.logger.info("Extracted %d unique domains from %d crt.sh entries", len(domains), len(entries))

        # 4. Upsert into assets table
        new_count, updated_count = await self._upsert_domains(domains)
        await self.db.commit()

        duration = time.monotonic() - start_time
        return CollectorResult(
            source=self.source_name,
            new_assets=new_count,
            updated_assets=updated_count,
            duration_seconds=duration,
            message=f"Discovered {new_count} new, updated {updated_count} existing domains",
        )

    def _extract_domains(self, entries: list[CrtshEntry]) -> set[str]:
        """Extract and normalize unique domains from crt.sh entries.

        Handles: newline-separated name_value, wildcard stripping, validation.
        """
        domains: set[str] = set()
        target_suffix = f".{self.target_domain}"

        for entry in entries:
            # name_value can contain multiple domains separated by newlines
            raw_names = entry.name_value.split("\n")
            for name in raw_names:
                name = name.strip().lower()

                # Strip wildcard prefix
                if name.startswith("*."):
                    name = name[2:]

                # Must be a subdomain of target or the target itself
                if name != self.target_domain and not name.endswith(target_suffix):
                    continue

                # Validate domain format
                if not _DOMAIN_PATTERN.match(name):
                    continue

                domains.add(name)

        return domains

    async def _upsert_domains(self, domains: set[str]) -> tuple[int, int]:
        """Insert new domains or update last_seen_at for existing ones.

        Uses get-or-create pattern for database-agnostic upsert.
        Returns (new_count, updated_count).
        """
        if not domains:
            return 0, 0

        # Check existing domains
        existing_query = select(Asset).where(
            Asset.domain_id == self.domain_id,
            Asset.asset_type == AssetType.DOMAIN,
            Asset.normalized_value.in_(domains),
        )
        result = await self.db.execute(existing_query)
        existing_map = {a.normalized_value: a for a in result.scalars()}

        new_count = 0
        updated_count = 0

        for domain in domains:
            if domain in existing_map:
                # Update last_seen_at for existing asset
                asset = existing_map[domain]
                asset.last_seen_at = func.now()
                updated_count += 1
            else:
                # Create new asset
                asset = Asset(
                    domain_id=self.domain_id,
                    asset_type=AssetType.DOMAIN,
                    value=domain,
                    normalized_value=domain,
                    source=self.source_name,
                    status=AssetStatus.IDENTIFIED,
                    metadata_={"discovery_method": "certificate_transparency"},
                )
                self.db.add(asset)
                new_count += 1

        return new_count, updated_count
