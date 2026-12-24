"""Tests for Discord notification service."""

import pytest
import respx
from httpx import Response

from app.services.notification_service import (
    _send_discord_embed,
    notify_collection_result,
    notify_collector_error,
    notify_daily_summary,
    notify_grade_change,
)


class FakeResult:
    """Minimal mock for CollectorResult."""
    def __init__(self, new_assets=0, updated_assets=0, errors=0, duration_seconds=1.0):
        self.new_assets = new_assets
        self.updated_assets = updated_assets
        self.errors = errors
        self.duration_seconds = duration_seconds


@pytest.mark.asyncio
async def test_send_embed_no_webhook(monkeypatch):
    """Returns False when no webhook URL configured."""
    monkeypatch.setattr("app.services.notification_service.settings.discord_webhook_url", None)
    result = await _send_discord_embed("Test", "Description", 0x3B82F6)
    assert result is False


@pytest.mark.asyncio
@respx.mock
async def test_send_embed_success(monkeypatch):
    """Successfully sends Discord embed."""
    monkeypatch.setattr(
        "app.services.notification_service.settings.discord_webhook_url",
        "https://discord.com/api/webhooks/test/test",
    )
    respx.post("https://discord.com/api/webhooks/test/test").mock(
        return_value=Response(204)
    )
    result = await _send_discord_embed("Test Title", "Test Desc", 0x3B82F6)
    assert result is True


@pytest.mark.asyncio
@respx.mock
async def test_send_embed_failure(monkeypatch):
    """Returns False on HTTP error."""
    monkeypatch.setattr(
        "app.services.notification_service.settings.discord_webhook_url",
        "https://discord.com/api/webhooks/test/test",
    )
    respx.post("https://discord.com/api/webhooks/test/test").mock(
        return_value=Response(429)
    )
    result = await _send_discord_embed("Test", "Desc", 0x3B82F6)
    assert result is False


@pytest.mark.asyncio
async def test_notify_collection_result_no_findings(monkeypatch):
    """No notification when no new assets or errors."""
    monkeypatch.setattr("app.services.notification_service.settings.discord_webhook_url", None)
    result = await notify_collection_result("crtsh", FakeResult())
    assert result is False


@pytest.mark.asyncio
async def test_notify_collector_error_no_webhook(monkeypatch):
    """Gracefully handles missing webhook."""
    monkeypatch.setattr("app.services.notification_service.settings.discord_webhook_url", None)
    result = await notify_collector_error("shodan", "API key invalid")
    assert result is False


@pytest.mark.asyncio
async def test_notify_daily_summary_no_webhook(monkeypatch):
    """Gracefully handles missing webhook."""
    monkeypatch.setattr("app.services.notification_service.settings.discord_webhook_url", None)
    summary = {
        "overall_score": 75,
        "grade": "MEDIUM",
        "total_assets": 100,
        "unresolved_threats": 5,
        "new_subdomains_24h": 2,
        "threat_count_by_severity": {"critical": 0, "high": 2, "medium": 3},
    }
    result = await notify_daily_summary(summary)
    assert result is False


@pytest.mark.asyncio
async def test_notify_grade_change_no_webhook(monkeypatch):
    """Gracefully handles missing webhook."""
    monkeypatch.setattr("app.services.notification_service.settings.discord_webhook_url", None)
    result = await notify_grade_change("MEDIUM", "HIGH", 55)
    assert result is False
