"""Tests for AbuseIPDB collector."""

import pytest
import respx
from httpx import AsyncClient, Response

from app.collectors.abuseipdb import AbuseIPDBCollector
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity


class TestAbuseIPDBCollector:
    """Test AbuseIPDB collector behavior."""

    @respx.mock
    async def test_skips_when_no_api_key(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.abuseipdb.settings.abuseipdb_api_key", None)
        client = AsyncClient()
        collector = AbuseIPDBCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 1
        assert "not configured" in result.message

    @respx.mock
    async def test_skips_when_no_ip_assets(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.abuseipdb.settings.abuseipdb_api_key", "test-key")
        client = AsyncClient()
        collector = AbuseIPDBCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 0
        assert "No IP assets" in result.message

    @respx.mock
    async def test_creates_threat_for_high_abuse_score(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.abuseipdb.settings.abuseipdb_api_key", "test-key")

        asset = Asset(
            asset_type=AssetType.IP_ADDRESS,
            value="203.0.113.10",
            normalized_value="203.0.113.10",
            source="shodan",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        respx.get("https://api.abuseipdb.com/api/v2/check").mock(
            return_value=Response(200, json={
                "data": {
                    "ipAddress": "203.0.113.10",
                    "isPublic": True,
                    "abuseConfidenceScore": 95,
                    "countryCode": "DE",
                    "isp": "Example ISP",
                    "totalReports": 150,
                    "numDistinctUsers": 42,
                    "lastReportedAt": "2026-03-25T10:00:00+00:00",
                },
            })
        )

        client = AsyncClient()
        collector = AbuseIPDBCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 0
        assert result.updated_assets == 1
        assert "1 threats" in result.message

    @respx.mock
    async def test_no_threat_for_low_abuse_score(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.abuseipdb.settings.abuseipdb_api_key", "test-key")

        asset = Asset(
            asset_type=AssetType.IP_ADDRESS,
            value="8.8.8.8",
            normalized_value="8.8.8.8",
            source="censys",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        respx.get("https://api.abuseipdb.com/api/v2/check").mock(
            return_value=Response(200, json={
                "data": {
                    "ipAddress": "8.8.8.8",
                    "isPublic": True,
                    "abuseConfidenceScore": 5,
                    "countryCode": "US",
                    "totalReports": 2,
                    "numDistinctUsers": 1,
                },
            })
        )

        client = AsyncClient()
        collector = AbuseIPDBCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 0
        assert "0 threats" in result.message

    @respx.mock
    async def test_cross_references_shodan_threats(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.abuseipdb.settings.abuseipdb_api_key", "test-key")

        asset = Asset(
            asset_type=AssetType.IP_ADDRESS,
            value="198.18.1.1",
            normalized_value="198.18.1.1",
            source="shodan",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        shodan_threat = Threat(
            asset_id=asset.id,
            title="SSH 포트 외부 노출",
            severity=ThreatSeverity.HIGH,
            base_deduction=22,
            exploit_multiplier=1.0,
            staleness_multiplier=1.0,
            final_deduction=22.0,
            confidence=ThreatConfidence.UNCONFIRMED,
            source="shodan",
        )
        db_session.add(shodan_threat)
        await db_session.flush()

        respx.get("https://api.abuseipdb.com/api/v2/check").mock(
            return_value=Response(200, json={
                "data": {
                    "ipAddress": "198.18.1.1",
                    "isPublic": True,
                    "abuseConfidenceScore": 75,
                    "countryCode": "KR",
                    "totalReports": 30,
                    "numDistinctUsers": 10,
                },
            })
        )

        client = AsyncClient()
        collector = AbuseIPDBCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        await collector.collect()

        await db_session.refresh(shodan_threat)
        assert shodan_threat.confidence == ThreatConfidence.CONFIRMED

    @respx.mock
    async def test_handles_api_error(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.abuseipdb.settings.abuseipdb_api_key", "test-key")

        asset = Asset(
            asset_type=AssetType.IP_ADDRESS,
            value="10.0.0.1",
            normalized_value="10.0.0.1",
            source="censys",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        respx.get("https://api.abuseipdb.com/api/v2/check").mock(
            return_value=Response(429, text="Rate limit exceeded")
        )

        client = AsyncClient()
        collector = AbuseIPDBCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors >= 1
