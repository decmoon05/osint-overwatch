"""Tests for scheduler API endpoints."""

import pytest


@pytest.mark.asyncio
async def test_list_jobs(api_client):
    """Scheduler jobs endpoint returns a list."""
    resp = await api_client.get("/api/v1/scheduler/jobs")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


@pytest.mark.asyncio
async def test_pause_requires_auth(api_client):
    """Pausing a job requires admin auth."""
    resp = await api_client.post("/api/v1/scheduler/jobs/fake_job/pause")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_resume_requires_auth(api_client):
    """Resuming a job requires admin auth."""
    resp = await api_client.post("/api/v1/scheduler/jobs/fake_job/resume")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_pause_nonexistent_job(admin_client):
    """Pausing a non-existent job returns error (admin)."""
    resp = await admin_client.post("/api/v1/scheduler/jobs/fake_job/pause")
    assert resp.status_code == 200
    data = resp.json()
    assert "error" in data


@pytest.mark.asyncio
async def test_resume_nonexistent_job(admin_client):
    """Resuming a non-existent job returns error (admin)."""
    resp = await admin_client.post("/api/v1/scheduler/jobs/fake_job/resume")
    assert resp.status_code == 200
    data = resp.json()
    assert "error" in data
