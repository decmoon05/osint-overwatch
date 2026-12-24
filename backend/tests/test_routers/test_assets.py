"""Integration tests for asset API endpoints."""

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset, AssetStatus, AssetType


async def _seed_assets(db: AsyncSession):
    """Insert test assets into the database."""
    assets = [
        Asset(
            asset_type=AssetType.DOMAIN,
            value="www.example.ac.kr",
            normalized_value="www.example.ac.kr",
            source="crtsh",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        ),
        Asset(
            asset_type=AssetType.DOMAIN,
            value="lib.example.ac.kr",
            normalized_value="lib.example.ac.kr",
            source="crtsh",
            status=AssetStatus.VERIFIED,
            domain_id=1,
        ),
        Asset(
            asset_type=AssetType.IP_RANGE,
            value="198.18.0.0/16",
            normalized_value="198.18.0.0/16",
            source="whois_krnic",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        ),
    ]
    db.add_all(assets)
    await db.commit()


class TestListAssets:
    async def test_returns_empty_list_initially(self, api_client):
        resp = await api_client.get("/api/v1/assets")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 0
        assert data["items"] == []

    async def test_returns_seeded_assets(self, api_client, db_session):
        await _seed_assets(db_session)
        resp = await api_client.get("/api/v1/assets")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 3

    async def test_filters_by_asset_type(self, api_client, db_session):
        await _seed_assets(db_session)
        resp = await api_client.get("/api/v1/assets", params={"asset_type": "domain"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 2

    async def test_filters_by_status(self, api_client, db_session):
        await _seed_assets(db_session)
        resp = await api_client.get("/api/v1/assets", params={"status": "verified"})
        data = resp.json()
        assert data["total"] == 1
        assert data["items"][0]["normalized_value"] == "lib.example.ac.kr"

    async def test_search_by_value(self, api_client, db_session):
        await _seed_assets(db_session)
        resp = await api_client.get("/api/v1/assets", params={"search": "lib"})
        data = resp.json()
        assert data["total"] == 1


class TestGetAsset:
    async def test_returns_asset_by_id(self, api_client, db_session):
        await _seed_assets(db_session)
        resp = await api_client.get("/api/v1/assets/1")
        assert resp.status_code == 200
        data = resp.json()
        assert data["normalized_value"] == "www.example.ac.kr"

    async def test_returns_404_for_missing_asset(self, api_client):
        resp = await api_client.get("/api/v1/assets/999")
        assert resp.status_code == 404


class TestAssetStats:
    async def test_returns_stats(self, api_client, db_session):
        await _seed_assets(db_session)
        resp = await api_client.get("/api/v1/assets/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total"] == 3
        assert data["by_type"]["domain"] == 2
        assert data["by_type"]["ip_range"] == 1
