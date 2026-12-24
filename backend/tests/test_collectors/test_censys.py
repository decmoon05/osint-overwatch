"""Tests for Censys collector (Platform API v3 — lookup-based enrichment)."""

import pytest
import respx
from httpx import AsyncClient, Response
from sqlalchemy import select

from app.collectors.censys import CensysCollector
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity


class TestCensysCollector:
    """Test Censys collector behavior."""

    @respx.mock
    async def test_skips_when_no_credentials(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.censys.settings.censys_api_token", None)
        client = AsyncClient()
        collector = CensysCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 1
        assert "not configured" in result.message

    @respx.mock
    async def test_skips_when_no_ip_assets(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.censys.settings.censys_api_token", "test-token")
        client = AsyncClient()
        collector = CensysCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 0
        assert "No IP assets" in result.message

    @respx.mock
    async def test_enriches_existing_ip_asset(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.censys.settings.censys_api_token", "test-token")

        # Seed an IP asset (as if discovered by Shodan)
        asset = Asset(
            asset_type=AssetType.IP_ADDRESS,
            value="198.18.2.1",
            normalized_value="198.18.2.1",
            source="shodan",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        # Mock Censys bulk lookup
        respx.post("https://api.platform.censys.io/v3/global/asset/host").mock(
            return_value=Response(200, json={
                "result": [{
                    "resource": {
                        "ip": "198.18.2.1",
                        "services": [
                            {"port": 443, "protocol": "HTTPS", "transport_protocol": "tcp"},
                            {"port": 22, "protocol": "SSH", "transport_protocol": "tcp"},
                        ],
                        "location": {
                            "country": "South Korea",
                            "country_code": "KR",
                            "city": "Daejeon",
                        },
                        "autonomous_system": {
                            "asn": 9286,
                            "description": "KOREN-AS",
                        },
                    },
                }],
            })
        )

        client = AsyncClient()
        collector = CensysCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 0
        assert result.updated_assets == 1

        # Verify metadata was enriched
        refreshed = (await db_session.execute(
            select(Asset).where(Asset.normalized_value == "198.18.2.1")
        )).scalar_one()
        meta = refreshed.metadata_
        assert meta["censys_geo"]["country_code"] == "KR"
        assert len(meta["censys_services"]) == 2
        assert meta["censys_as"]["asn"] == 9286

    @respx.mock
    async def test_cross_references_shodan_threats(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.censys.settings.censys_api_token", "test-token")

        # Seed IP asset + unconfirmed Shodan threat
        asset = Asset(
            asset_type=AssetType.IP_ADDRESS,
            value="198.18.2.1",
            normalized_value="198.18.2.1",
            source="shodan",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        threat = Threat(
            asset_id=asset.id,
            source="shodan",
            title="Open SSH port",
            severity=ThreatSeverity.MEDIUM,
            base_deduction=15,
            final_deduction=15.0,
            confidence=ThreatConfidence.UNCONFIRMED,
        )
        db_session.add(threat)
        await db_session.flush()

        respx.post("https://api.platform.censys.io/v3/global/asset/host").mock(
            return_value=Response(200, json={
                "result": [{
                    "resource": {
                        "ip": "198.18.2.1",
                        "services": [{"port": 22, "protocol": "SSH", "transport_protocol": "tcp"}],
                        "location": {},
                        "autonomous_system": {},
                    },
                }],
            })
        )

        client = AsyncClient()
        collector = CensysCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert "1 confidence upgrades" in result.message

        # Verify threat was upgraded
        refreshed = (await db_session.execute(
            select(Threat).where(Threat.id == threat.id)
        )).scalar_one()
        assert refreshed.confidence == ThreatConfidence.CONFIRMED

    @respx.mock
    async def test_handles_api_error(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.censys.settings.censys_api_token", "test-token")

        asset = Asset(
            asset_type=AssetType.IP_ADDRESS,
            value="198.18.2.1",
            normalized_value="198.18.2.1",
            source="shodan",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        respx.post("https://api.platform.censys.io/v3/global/asset/host").mock(
            return_value=Response(403, json={"detail": "Forbidden"})
        )

        client = AsyncClient()
        collector = CensysCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 1
