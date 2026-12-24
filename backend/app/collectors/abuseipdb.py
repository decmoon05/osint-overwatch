"""AbuseIPDB collector — checks malicious IP reputation.

Queries AbuseIPDB for all known IP_ADDRESS assets in the database.
Free tier: 1,000 checks per day.
Complements Shodan/Censys by adding IP reputation data (abuse reports).
"""

import logging
import time

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.collectors.base import BaseCollector
from app.config import settings
from app.models.asset import Asset, AssetType
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity
from app.schemas.collector import AbuseIPDBResponse, CollectorResult

logger = logging.getLogger(__name__)

# AbuseIPDB confidence score → threat severity mapping
ABUSE_SCORE_THRESHOLDS = [
    (90, ThreatSeverity.CRITICAL, 35, "악성 IP (abuse score >= 90)"),
    (70, ThreatSeverity.HIGH, 22, "의심 IP (abuse score >= 70)"),
    (50, ThreatSeverity.MEDIUM, 10, "주의 IP (abuse score >= 50)"),
]


class AbuseIPDBCollector(BaseCollector):
    """Check IP reputation via AbuseIPDB API."""

    source_name = "abuseipdb"
    ABUSEIPDB_API = "https://api.abuseipdb.com/api/v2"

    def __init__(self, http_client: httpx.AsyncClient, db_session: AsyncSession, **kwargs):
        super().__init__(http_client, db_session, **kwargs)

    async def collect(self) -> CollectorResult:
        start_time = time.monotonic()

        if not settings.abuseipdb_api_key:
            return CollectorResult(
                source=self.source_name,
                errors=1,
                duration_seconds=time.monotonic() - start_time,
                message="ABUSEIPDB_API_KEY not configured — skipping",
            )

        # Get all known IP assets from DB
        ip_assets = await self._get_ip_assets()
        if not ip_assets:
            return CollectorResult(
                source=self.source_name,
                duration_seconds=time.monotonic() - start_time,
                message="No IP assets to check",
            )

        # Rate limit: 1,000 checks/day free tier → cap at 200 per run (5 runs/day headroom)
        max_checks = min(len(ip_assets), 200)
        ip_assets = ip_assets[:max_checks]

        new_threats = 0
        updated_assets = 0
        errors = 0

        for asset in ip_assets:
            try:
                response = await self._check_ip(asset.value)
                if response:
                    nt, ua = await self._process_report(asset, response)
                    new_threats += nt
                    updated_assets += ua
            except httpx.HTTPError as exc:
                self.logger.error("AbuseIPDB check failed for %s: %s", asset.value, exc)
                errors += 1

        await self.db.commit()
        duration = time.monotonic() - start_time

        return CollectorResult(
            source=self.source_name,
            updated_assets=updated_assets,
            errors=errors,
            duration_seconds=duration,
            message=f"Checked {len(ip_assets)} IPs, found {new_threats} threats",
        )

    async def _get_ip_assets(self) -> list[Asset]:
        """Get all IP_ADDRESS assets from the database."""
        result = await self.db.execute(
            select(Asset).where(
                Asset.domain_id == self.domain_id,
                Asset.asset_type == AssetType.IP_ADDRESS,
            )
        )
        return list(result.scalars().all())

    async def _check_ip(self, ip_address: str) -> AbuseIPDBResponse | None:
        """Query AbuseIPDB for a single IP."""
        resp = await self._timed_request(
            "GET",
            f"{self.ABUSEIPDB_API}/check",
            params={"ipAddress": ip_address, "maxAgeInDays": 90},
            headers={
                "Key": settings.abuseipdb_api_key,
                "Accept": "application/json",
            },
        )
        resp.raise_for_status()
        return AbuseIPDBResponse.model_validate(resp.json())

    async def _process_report(
        self, asset: Asset, response: AbuseIPDBResponse
    ) -> tuple[int, int]:
        """Process AbuseIPDB report: update metadata, create threats, cross-reference."""
        report = response.data
        new_threats = 0

        # Update asset metadata with AbuseIPDB info
        current_meta = asset.metadata_ or {}
        current_meta["abuseipdb"] = {
            "abuse_confidence_score": report.abuseConfidenceScore,
            "total_reports": report.totalReports,
            "country_code": report.countryCode,
            "isp": report.isp,
            "last_reported_at": report.lastReportedAt,
        }
        asset.metadata_ = current_meta
        asset.last_seen_at = func.now()

        # Create threat if above threshold (highest matching only)
        for min_score, severity, deduction, title in ABUSE_SCORE_THRESHOLDS:
            if report.abuseConfidenceScore >= min_score:
                new_threats += await self._create_threat(
                    asset, title, severity, deduction, report
                )
                break

        # Cross-reference: upgrade Shodan/Censys threats to CONFIRMED
        if report.abuseConfidenceScore >= 50:
            await self._cross_reference_threats(asset)

        return new_threats, 1

    async def _create_threat(
        self,
        asset: Asset,
        title: str,
        severity: ThreatSeverity,
        base_deduction: int,
        report,
    ) -> int:
        """Create a threat if not duplicate. Returns 1 if created, 0 if exists."""
        existing = (await self.db.execute(
            select(Threat).where(
                Threat.asset_id == asset.id,
                Threat.source == self.source_name,
                Threat.resolved_at.is_(None),
            )
        )).scalar_one_or_none()

        if existing:
            return 0

        threat = Threat(
            asset_id=asset.id,
            title=title,
            description=(
                f"AbuseIPDB 악성 IP 탐지: {asset.value} "
                f"(신뢰도 {report.abuseConfidenceScore}%, "
                f"신고 {report.totalReports}건)"
            ),
            severity=severity,
            base_deduction=base_deduction,
            exploit_multiplier=1.0,
            staleness_multiplier=1.0,
            final_deduction=float(base_deduction),
            confidence=ThreatConfidence.UNCONFIRMED,
            source=self.source_name,
            source_data={
                "ip": asset.value,
                "abuse_confidence_score": report.abuseConfidenceScore,
                "total_reports": report.totalReports,
                "country_code": report.countryCode,
                "isp": report.isp,
                "last_reported_at": report.lastReportedAt,
            },
        )
        self.db.add(threat)
        await self.db.flush()
        return 1

    async def _cross_reference_threats(self, asset: Asset) -> None:
        """Upgrade confidence on Shodan/Censys threats if AbuseIPDB confirms malicious."""
        other_threats = (await self.db.execute(
            select(Threat).where(
                Threat.asset_id == asset.id,
                Threat.source.in_(["shodan", "censys"]),
                Threat.confidence == ThreatConfidence.UNCONFIRMED,
                Threat.resolved_at.is_(None),
            )
        )).scalars().all()

        for threat in other_threats:
            threat.confidence = ThreatConfidence.CONFIRMED
            self.logger.info(
                "Upgraded threat %d confidence to CONFIRMED (AbuseIPDB corroboration)",
                threat.id,
            )
