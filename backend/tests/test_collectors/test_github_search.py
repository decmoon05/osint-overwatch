"""Tests for GitHub Search collector."""

import pytest
import respx
from httpx import AsyncClient, Response

from app.collectors.github_search import GithubSearchCollector


class TestGithubSearchCollector:
    """Test GitHub Search collector behavior."""

    @respx.mock
    async def test_skips_when_no_token(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.github_search.settings.github_token", None)
        client = AsyncClient()
        collector = GithubSearchCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 1
        assert "not configured" in result.message

    @respx.mock
    async def test_collect_detects_code_leaks(self, db_session, monkeypatch):
        monkeypatch.setattr("app.collectors.github_search.settings.github_token", "test-token")

        # Mock rate limit check
        respx.get("https://api.github.com/rate_limit").mock(
            return_value=Response(200, json={
                "resources": {"search": {"remaining": 20}},
            })
        )

        # Mock code search
        respx.get("https://api.github.com/search/code").mock(
            return_value=Response(200, json={
                "total_count": 1,
                "items": [{
                    "name": "config.py",
                    "path": "src/config.py",
                    "html_url": "https://github.com/test/repo/blob/main/src/config.py",
                    "repository": {"full_name": "test/example-project"},
                    "text_matches": [],
                }],
            })
        )

        client = AsyncClient()
        collector = GithubSearchCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 0
