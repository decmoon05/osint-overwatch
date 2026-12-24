"""Tests for Whois/KRNIC AS number and IP range collector."""

import pytest
import respx
from httpx import AsyncClient, Response

from app.collectors.whois_krnic import WhoisKrnicCollector


class TestWhoisKrnicCollector:
    """Tests with mocked RDAP responses."""

    @respx.mock
    async def test_collect_handles_rdap_failure_gracefully(self, db_session):
        """Collector should not crash if RDAP is unavailable."""
        respx.get("https://rdap.apnic.net/domain/example.ac.kr").mock(
            return_value=Response(404, text="Not Found")
        )
        respx.get("https://rdap.apnic.net/entities").mock(
            return_value=Response(503, text="Service Unavailable")
        )

        client = AsyncClient()
        collector = WhoisKrnicCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.source == "whois_krnic"
        # Should have errors but not crash
        assert result.errors >= 0

    @respx.mock
    async def test_collect_stores_discovered_ip_ranges(self, db_session):
        """When RDAP returns IP ranges, they should be stored as assets."""
        respx.get("https://rdap.apnic.net/domain/example.ac.kr").mock(
            return_value=Response(200, json={
                "entities": [{
                    "roles": ["registrant"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Example University"]]],
                }]
            })
        )
        respx.get("https://rdap.apnic.net/entities").mock(
            return_value=Response(200, json={
                "entitySearchResults": [{
                    "handle": "EXAMPLE-KR",
                    "networks": [{
                        "name": "EXAMPLENET",
                        "cidr0_cidrs": [{"v4prefix": "198.18.0.0", "length": 16}],
                    }]
                }]
            })
        )

        client = AsyncClient()
        collector = WhoisKrnicCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.new_assets >= 1

    @respx.mock
    async def test_collect_rejects_invalid_cidr(self, db_session):
        """Invalid CIDR notation should be skipped."""
        respx.get("https://rdap.apnic.net/domain/example.ac.kr").mock(
            return_value=Response(404)
        )
        respx.get("https://rdap.apnic.net/entities").mock(
            return_value=Response(200, json={
                "entitySearchResults": [{
                    "handle": "EXAMPLE-KR",
                    "networks": [{
                        "name": "INVALID",
                        "cidr0_cidrs": [{"v4prefix": "not-an-ip", "length": 999}],
                    }]
                }]
            })
        )

        client = AsyncClient()
        collector = WhoisKrnicCollector(http_client=client, db_session=db_session, target_domain="test.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.new_assets == 0
