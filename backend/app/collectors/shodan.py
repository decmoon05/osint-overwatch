"""Shodan collector — discovers open ports and known vulnerabilities.

Queries Shodan API for target IP ranges and hostnames.
Academic tier: 10,000 credits/month, vuln filter enabled, CVSS-based severity.

WARNING: On-Demand Scan API (/shodan/scan) is NEVER used.
         능동 스캔은 정보통신망법 제48조 위반 가능. Search API만 사용 (패시브 OSINT).
"""

import logging
import time

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.collectors.base import BaseCollector
from app.config import settings
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity
from app.schemas.collector import CollectorResult, ShodanHost, ShodanSearchResult

logger = logging.getLogger(__name__)

# Ports that should never be publicly exposed
RISKY_PORTS: dict[int, tuple[str, ThreatSeverity, int]] = {
    22: ("SSH 포트 외부 노출", ThreatSeverity.HIGH, 22),
    23: ("Telnet 포트 외부 노출", ThreatSeverity.CRITICAL, 35),
    3389: ("RDP 포트 외부 노출", ThreatSeverity.HIGH, 25),
    3306: ("MySQL 포트 외부 노출", ThreatSeverity.CRITICAL, 35),
    5432: ("PostgreSQL 포트 외부 노출", ThreatSeverity.CRITICAL, 35),
    6379: ("Redis 포트 외부 노출", ThreatSeverity.CRITICAL, 35),
    27017: ("MongoDB 포트 외부 노출", ThreatSeverity.CRITICAL, 35),
    21: ("FTP 포트 외부 노출", ThreatSeverity.HIGH, 22),
}



class ShodanCollector(BaseCollector):
    """Discover open ports and vulnerabilities via Shodan API."""

    source_name = "shodan"
    SHODAN_API = "https://api.shodan.io"

    def __init__(self, http_client: httpx.AsyncClient, db_session: AsyncSession, **kwargs):
        super().__init__(http_client, db_session, **kwargs)
        self._seen_ips: dict[str, Asset] = {}

    async def collect(self) -> CollectorResult:
        start_time = time.monotonic()

        if not settings.shodan_api_key:
            return CollectorResult(
                source=self.source_name,
                errors=1,
                duration_seconds=time.monotonic() - start_time,
                message="SHODAN_API_KEY not configured — skipping",
            )

        # Check remaining credits (Academic: 10,000/month, keep reserve for manual use)
        credits = await self._check_credits()
        if credits is not None and credits < settings.shodan_credit_reserve:
            return CollectorResult(
                source=self.source_name,
                errors=1,
                duration_seconds=time.monotonic() - start_time,
                message=f"Shodan credits low ({credits} remaining, reserve={settings.shodan_credit_reserve})",
            )

        new_assets = 0
        new_threats = 0
        errors = 0

        # Search by hostname
        try:
            result = await self._search(f"hostname:.{self.target_domain}")
            na, nt = await self._process_hosts(result.matches)
            new_assets += na
            new_threats += nt
        except httpx.HTTPError as exc:
            self.logger.error("Shodan hostname search failed: %s", exc)
            errors += 1

        # Search known IP ranges from DB (Academic: 10,000 credits → 더 많은 범위 검색)
        ip_ranges = await self._get_known_ip_ranges()
        for cidr in ip_ranges[:settings.shodan_max_ip_ranges]:
            try:
                result = await self._search(f"net:{cidr}")
                na, nt = await self._process_hosts(result.matches)
                new_assets += na
                new_threats += nt
            except httpx.HTTPError as exc:
                self.logger.error("Shodan search for %s failed: %s", cidr, exc)
                errors += 1

        # Strategy 3: vuln 필터 검색 (Academic 전용 — 취약점이 있는 호스트만)
        # NOTE: Search API 사용 (패시브). /shodan/scan (능동 스캔) 절대 사용 금지.
        try:
            result = await self._search(
                f"hostname:.{self.target_domain} has_vuln:true"
            )
            na, nt = await self._process_hosts(result.matches)
            new_assets += na
            new_threats += nt
            self.logger.info(
                "Shodan vuln search: %d hosts with vulnerabilities", len(result.matches)
            )
        except httpx.HTTPError as exc:
            self.logger.error("Shodan vuln search failed: %s", exc)
            errors += 1

        # 잔여 크레딧 로깅
        remaining = await self._check_credits()
        if remaining is not None:
            self.logger.info("Shodan credits remaining: %d", remaining)

        await self.db.commit()
        duration = time.monotonic() - start_time

        return CollectorResult(
            source=self.source_name,
            new_assets=new_assets,
            errors=errors,
            duration_seconds=duration,
            message=f"Found {new_assets} new assets, {new_threats} threats",
        )

    async def _check_credits(self) -> int | None:
        try:
            resp = await self._timed_request(
                "GET", f"{self.SHODAN_API}/api-info",
                params={"key": settings.shodan_api_key},
            )
            resp.raise_for_status()
            data = resp.json()
            return data.get("query_credits", 0)
        except httpx.HTTPError:
            return None

    async def _search(self, query: str) -> ShodanSearchResult:
        resp = await self._timed_request(
            "GET", f"{self.SHODAN_API}/shodan/host/search",
            params={"key": settings.shodan_api_key, "query": query},
        )
        resp.raise_for_status()
        return ShodanSearchResult.model_validate(resp.json())

    async def _get_known_ip_ranges(self) -> list[str]:
        result = await self.db.execute(
            select(Asset.value).where(
                Asset.domain_id == self.domain_id,
                Asset.asset_type == AssetType.IP_RANGE,
            )
        )
        return [row[0] for row in result.fetchall()]

    async def _process_hosts(self, hosts: list[ShodanHost]) -> tuple[int, int]:
        new_assets = 0
        new_threats = 0

        for host in hosts:
            # 세션 내 캐시 먼저 확인 (같은 collect() 내 여러 검색에서 동일 IP 중복 방지)
            if host.ip_str in self._seen_ips:
                asset = self._seen_ips[host.ip_str]
                asset.last_seen_at = func.now()
            else:
                # DB에서 기존 자산 조회
                existing = (await self.db.execute(
                    select(Asset).where(
                        Asset.domain_id == self.domain_id,
                        Asset.asset_type == AssetType.IP_ADDRESS,
                        Asset.normalized_value == host.ip_str,
                    )
                )).scalar_one_or_none()

                if existing:
                    existing.last_seen_at = func.now()
                    if host.location and existing.metadata_:
                        if not existing.metadata_.get("latitude"):
                            existing.metadata_ = {
                                **existing.metadata_,
                                "latitude": host.location.get("latitude"),
                                "longitude": host.location.get("longitude"),
                                "country_code": host.location.get("country_code"),
                                "city": host.location.get("city"),
                            }
                    asset = existing
                else:
                    meta = {
                        "discovery_method": "shodan_search",
                        "hostnames": host.hostnames,
                        "os": host.os,
                        "ports": host.ports,
                    }
                    if host.location:
                        meta["latitude"] = host.location.get("latitude")
                        meta["longitude"] = host.location.get("longitude")
                        meta["country_code"] = host.location.get("country_code")
                        meta["city"] = host.location.get("city")
                    asset = Asset(
                        domain_id=self.domain_id,
                        asset_type=AssetType.IP_ADDRESS,
                        value=host.ip_str,
                        normalized_value=host.ip_str,
                        source=self.source_name,
                        status=AssetStatus.IDENTIFIED,
                        metadata_=meta,
                    )
                    self.db.add(asset)
                    await self.db.flush()
                    new_assets += 1

                self._seen_ips[host.ip_str] = asset

            # Create threats for risky open ports
            for port in host.ports:
                if port in RISKY_PORTS:
                    title, severity, deduction = RISKY_PORTS[port]
                    new_threats += await self._create_threat(
                        asset, title, severity, deduction, {"port": port, "ip": host.ip_str}
                    )

            # Create threats for known CVEs
            # Shodan API는 CVE ID만 list[str]로 제공 (CVSS 미포함).
            # 수집 단계에서는 NVD 조회 없이 CVE ID만 빠르게 저장.
            # NVD enrichment (CVSS, 설명)는 별도 /enrich 엔드포인트에서 처리.
            if host.vulns:
                cve_ids = host.vulns if isinstance(host.vulns, list) else list(host.vulns.keys())
                total_cves = len(cve_ids)

                # 상위 10개만 개별 위협 등록 (CVSS 없이 — enrichment에서 보강)
                for cve_id in cve_ids[:10]:
                    new_threats += await self._create_threat(
                        asset,
                        f"알려진 취약점: {cve_id}",
                        ThreatSeverity.HIGH,  # NVD enrichment 전까지 HIGH로 보수적 분류
                        22,
                        {"cve_id": cve_id, "ip": host.ip_str},
                        cve_id=cve_id,
                    )

                # 나머지 CVE → 그룹 요약 1건
                remaining = cve_ids[10:]
                if remaining:
                    new_threats += await self._create_threat(
                        asset,
                        f"추가 취약점 {len(remaining)}건",
                        ThreatSeverity.HIGH,
                        22,
                        {
                            "ip": host.ip_str,
                            "cve_count": len(remaining),
                            "cve_sample": remaining[:20],
                            "note": "NVD enrichment 대기 중",
                        },
                    )

                self.logger.info(
                    "IP %s: %d total CVEs → %d individual + %d grouped (NVD enrichment pending)",
                    host.ip_str, total_cves, min(10, total_cves), max(0, total_cves - 10),
                )

        return new_assets, new_threats

    async def _create_threat(
        self,
        asset: Asset,
        title: str,
        severity: ThreatSeverity,
        base_deduction: int,
        source_data: dict,
        cve_id: str | None = None,
        exploit_multiplier: float = 1.0,
        description: str | None = None,
    ) -> int:
        # Check for duplicate threat (cve_id 기반 중복 체크 우선)
        if cve_id:
            existing = (await self.db.execute(
                select(Threat).where(
                    Threat.asset_id == asset.id,
                    Threat.cve_id == cve_id,
                    Threat.source == self.source_name,
                    Threat.resolved_at.is_(None),
                )
            )).scalar_one_or_none()
        else:
            existing = (await self.db.execute(
                select(Threat).where(
                    Threat.asset_id == asset.id,
                    Threat.title == title,
                    Threat.source == self.source_name,
                    Threat.resolved_at.is_(None),
                )
            )).scalar_one_or_none()

        if existing:
            return 0

        threat = Threat(
            asset_id=asset.id,
            title=title,
            description=description or f"Shodan에서 탐지: {title}",
            severity=severity,
            base_deduction=base_deduction,
            exploit_multiplier=exploit_multiplier,
            staleness_multiplier=1.0,
            final_deduction=base_deduction * exploit_multiplier,
            confidence=ThreatConfidence.CONFIRMED,
            source=self.source_name,
            source_data=source_data,
            cve_id=cve_id,
        )
        self.db.add(threat)
        await self.db.flush()
        return 1
