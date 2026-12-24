"""Tests for report API endpoints."""

import pytest


@pytest.mark.asyncio
async def test_weekly_report_json(api_client):
    """Weekly report JSON endpoint returns valid data."""
    resp = await api_client.get("/api/v1/reports/weekly")
    assert resp.status_code == 200
    data = resp.json()
    assert "summary" in data
    assert "new_threats" in data
    assert "recommendations" in data


@pytest.mark.asyncio
async def test_weekly_report_html(api_client):
    """Weekly report HTML endpoint returns valid HTML."""
    resp = await api_client.get("/api/v1/reports/weekly/html")
    assert resp.status_code == 200
    assert "<!DOCTYPE html>" in resp.text
    assert "OSINT Overwatch" in resp.text


@pytest.mark.asyncio
async def test_weekly_report_markdown(api_client):
    """Weekly report Markdown endpoint returns valid markdown."""
    resp = await api_client.get("/api/v1/reports/weekly/markdown")
    assert resp.status_code == 200
    data = resp.json()
    assert "markdown" in data
    assert "OSINT Overwatch" in data["markdown"]


@pytest.mark.asyncio
async def test_generate_report_requires_auth(api_client):
    """Manual report generation requires admin auth."""
    resp = await api_client.post("/api/v1/reports/generate?days=7")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_generate_report(admin_client):
    """Manual report generation returns summary (admin only)."""
    resp = await admin_client.post("/api/v1/reports/generate?days=7")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "generated"
    assert data["period_days"] == 7


@pytest.mark.asyncio
async def test_report_custom_days(api_client):
    """Report supports custom day range."""
    resp = await api_client.get("/api/v1/reports/weekly?days=30")
    assert resp.status_code == 200
    data = resp.json()
    assert data["period_days"] == 30
