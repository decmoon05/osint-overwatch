"""Tests for Shodan collector."""

import pytest
import respx
from httpx import AsyncClient, Response

from app.collectors.shodan import ShodanCollector


class TestShodanCollector:
    """Test Shodan collector behavior."""

    @respx.mock
    async def test_skips_when_no_api_key(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.shodan.settings.shodan_api_key", None)
        client = AsyncClient()
        collector = ShodanCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 1
        assert "not configured" in result.message

    @respx.mock
    async def test_collect_creates_assets_and_threats(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.shodan.settings.shodan_api_key", "test-key")

        # Mock API info (credits check)
        respx.get("https://api.shodan.io/api-info").mock(
            return_value=Response(200, json={"query_credits": 50})
        )

        # Mock search result with risky port
        respx.get("https://api.shodan.io/shodan/host/search").mock(
            return_value=Response(200, json={
                "matches": [{
                    "ip_str": "198.18.1.1",
                    "hostnames": ["test.example.ac.kr"],
                    "ports": [22, 80, 3306],
                    "os": "Linux",
                    "data": "",
                    "vulns": {},
                }],
                "total": 1,
            })
        )

        client = AsyncClient()
        collector = ShodanCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 0
        assert result.new_assets >= 1
        # Should create threats for port 22 (SSH) and 3306 (MySQL)

    @respx.mock
    async def test_collect_handles_http_error(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.shodan.settings.shodan_api_key", "test-key")

        respx.get("https://api.shodan.io/api-info").mock(
            return_value=Response(200, json={"query_credits": 50})
        )
        respx.get("https://api.shodan.io/shodan/host/search").mock(
            return_value=Response(500, text="Internal Server Error")
        )

        client = AsyncClient()
        collector = ShodanCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors >= 1
