"""Tests for Google Dork collector (Serper.dev)."""

import pytest
import respx
from httpx import AsyncClient, Response

from app.collectors.google_dork import GoogleDorkCollector


class TestGoogleDorkCollector:
    """Test Google Dork collector behavior."""

    @respx.mock
    async def test_skips_when_no_credentials(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.google_dork.settings.serper_api_key", None)
        client = AsyncClient()
        collector = GoogleDorkCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 1
        assert "not configured" in result.message

    @respx.mock
    async def test_collect_finds_sensitive_pages(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.google_dork.settings.serper_api_key", "test-key")

        respx.post("https://google.serper.dev/search").mock(
            return_value=Response(200, json={
                "organic": [{
                    "title": "Admin Login - Example",
                    "link": "https://admin.example.ac.kr/login",
                    "snippet": "Admin login page",
                    "position": 1,
                }],
            })
        )

        client = AsyncClient()
        collector = GoogleDorkCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 0
