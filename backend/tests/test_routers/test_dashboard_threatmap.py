"""Tests for ThreatMap API endpoint."""

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset, AssetType, AssetStatus
from app.models.threat import Threat, ThreatSeverity, ThreatConfidence


@pytest.mark.asyncio
async def test_threat_map_empty(api_client):
    """Returns empty threats when no IP assets exist."""
    resp = await api_client.get("/api/v1/dashboard/threat-map")
    assert resp.status_code == 200
    data = resp.json()
    assert data["campus"]["lat"] == pytest.approx(37.5665)
    assert data["campus"]["lng"] == pytest.approx(126.9780)
    assert data["threats"] == []


@pytest.mark.asyncio
async def test_threat_map_with_geo_data(db_session: AsyncSession, api_client):
    """Returns threats with geo coordinates from Censys metadata."""
    asset = Asset(
        asset_type=AssetType.IP_ADDRESS,
        value="1.2.3.4",
        normalized_value="1.2.3.4",
        source="shodan",
        status=AssetStatus.ANALYZED,
        domain_id=1,
        metadata_={
            "censys_geo": {
                "latitude": 52.52,
                "longitude": 13.405,
                "country_code": "DE",
            }
        },
    )
    db_session.add(asset)
    await db_session.flush()

    threat = Threat(
        asset_id=asset.id,
        title="SSH 포트 외부 노출",
        severity=ThreatSeverity.HIGH,
        base_deduction=22,
        final_deduction=22.0,
        confidence=ThreatConfidence.UNCONFIRMED,
        source="shodan",
    )
    db_session.add(threat)
    await db_session.commit()

    resp = await api_client.get("/api/v1/dashboard/threat-map")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["threats"]) == 1
    assert data["threats"][0]["ip"] == "1.2.3.4"
    assert data["threats"][0]["lat"] == pytest.approx(52.52)
    assert data["threats"][0]["country"] == "DE"
    assert data["threats"][0]["severity"] == "high"


@pytest.mark.asyncio
async def test_threat_map_skips_no_geo(db_session: AsyncSession, api_client):
    """Skips IP assets without geo coordinates."""
    asset = Asset(
        asset_type=AssetType.IP_ADDRESS,
        value="5.6.7.8",
        normalized_value="5.6.7.8",
        source="shodan",
        status=AssetStatus.IDENTIFIED,
        domain_id=1,
        metadata_={},
    )
    db_session.add(asset)
    await db_session.flush()

    threat = Threat(
        asset_id=asset.id,
        title="Open port",
        severity=ThreatSeverity.MEDIUM,
        base_deduction=10,
        final_deduction=10.0,
        confidence=ThreatConfidence.UNCONFIRMED,
        source="shodan",
    )
    db_session.add(threat)
    await db_session.commit()

    resp = await api_client.get("/api/v1/dashboard/threat-map")
    assert resp.status_code == 200
    assert len(resp.json()["threats"]) == 0
