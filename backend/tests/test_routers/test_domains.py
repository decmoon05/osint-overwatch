import pytest


@pytest.mark.asyncio
async def test_list_domains(api_client):
    """List domains returns the test domain."""
    resp = await api_client.get("/api/v1/domains")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) >= 1
    assert data[0]["name"] == "test.ac.kr"


@pytest.mark.asyncio
async def test_create_domain_requires_auth(api_client):
    """Creating domain requires admin."""
    resp = await api_client.post("/api/v1/domains", json={"name": "new.com", "display_name": "New"})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_create_domain(admin_client):
    """Admin can create a domain."""
    resp = await admin_client.post("/api/v1/domains", json={"name": "example.com", "display_name": "Example Corp"})
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "example.com"
    assert data["display_name"] == "Example Corp"
    assert data["status"] == "active"


@pytest.mark.asyncio
async def test_get_domain(api_client):
    """Get single domain by ID."""
    # First get the list to find ID
    resp = await api_client.get("/api/v1/domains")
    domain_id = resp.json()[0]["id"]
    resp = await api_client.get(f"/api/v1/domains/{domain_id}")
    assert resp.status_code == 200
    assert resp.json()["name"] == "test.ac.kr"


@pytest.mark.asyncio
async def test_delete_domain_requires_auth(api_client):
    """Deleting domain requires admin."""
    resp = await api_client.get("/api/v1/domains")
    domain_id = resp.json()[0]["id"]
    resp = await api_client.delete(f"/api/v1/domains/{domain_id}")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_delete_domain(admin_client):
    """Admin can delete a domain."""
    # Create one to delete
    resp = await admin_client.post("/api/v1/domains", json={"name": "delete-me.com", "display_name": "Delete Me"})
    domain_id = resp.json()["id"]
    resp = await admin_client.delete(f"/api/v1/domains/{domain_id}")
    assert resp.status_code == 204
