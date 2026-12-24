"""Tests for crt.sh Certificate Transparency collector."""

import json
from pathlib import Path

import pytest
import respx
from httpx import AsyncClient, Response

from app.collectors.crtsh import CrtshCollector

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


def load_fixture(name: str):
    with open(FIXTURES_DIR / name) as f:
        return json.load(f)


class TestCrtshDomainExtraction:
    """Test domain extraction and normalization logic."""

    @pytest.fixture
    def collector(self, db_session):
        client = AsyncClient()
        return CrtshCollector(http_client=client, db_session=db_session, target_domain="example.ac.kr", domain_id=1)

    def test_extracts_simple_domains(self, collector):
        from app.schemas.collector import CrtshEntry
        entries = [
            CrtshEntry.model_validate({
                "issuer_ca_id": 1,
                "issuer_name": "test",
                "common_name": "www.example.ac.kr",
                "name_value": "www.example.ac.kr",
                "serial_number": "abc",
                "not_before": "2024-01-01T00:00:00",
                "not_after": "2024-12-31T00:00:00",
            })
        ]
        domains = collector._extract_domains(entries)
        assert "www.example.ac.kr" in domains

    def test_handles_newline_separated_domains(self, collector):
        from app.schemas.collector import CrtshEntry
        entries = [
            CrtshEntry.model_validate({
                "issuer_ca_id": 1,
                "issuer_name": "test",
                "common_name": "*.example.ac.kr",
                "name_value": "lib.example.ac.kr\nportal.example.ac.kr\nmail.example.ac.kr",
                "serial_number": "abc",
                "not_before": "2024-01-01T00:00:00",
                "not_after": "2024-12-31T00:00:00",
            })
        ]
        domains = collector._extract_domains(entries)
        assert domains == {"lib.example.ac.kr", "portal.example.ac.kr", "mail.example.ac.kr"}

    def test_strips_wildcard_prefix(self, collector):
        from app.schemas.collector import CrtshEntry
        entries = [
            CrtshEntry.model_validate({
                "issuer_ca_id": 1,
                "issuer_name": "test",
                "common_name": "*.example.ac.kr",
                "name_value": "*.example.ac.kr",
                "serial_number": "abc",
                "not_before": "2024-01-01T00:00:00",
                "not_after": "2024-12-31T00:00:00",
            })
        ]
        domains = collector._extract_domains(entries)
        assert "example.ac.kr" in domains
        assert "*.example.ac.kr" not in domains

    def test_rejects_non_target_domains(self, collector):
        from app.schemas.collector import CrtshEntry
        entries = [
            CrtshEntry.model_validate({
                "issuer_ca_id": 1,
                "issuer_name": "test",
                "common_name": "evil.example.com",
                "name_value": "evil.example.com\nnotexample.ac.kr.evil.com",
                "serial_number": "abc",
                "not_before": "2024-01-01T00:00:00",
                "not_after": "2024-12-31T00:00:00",
            })
        ]
        domains = collector._extract_domains(entries)
        assert len(domains) == 0

    def test_normalizes_to_lowercase(self, collector):
        from app.schemas.collector import CrtshEntry
        entries = [
            CrtshEntry.model_validate({
                "issuer_ca_id": 1,
                "issuer_name": "test",
                "common_name": "WWW.EXAMPLE.AC.KR",
                "name_value": "WWW.EXAMPLE.AC.KR",
                "serial_number": "abc",
                "not_before": "2024-01-01T00:00:00",
                "not_after": "2024-12-31T00:00:00",
            })
        ]
        domains = collector._extract_domains(entries)
        assert "www.example.ac.kr" in domains

    def test_deduplicates_across_entries(self, collector):
        from app.schemas.collector import CrtshEntry
        entries = [
            CrtshEntry.model_validate({
                "issuer_ca_id": 1,
                "issuer_name": "test",
                "common_name": "www.example.ac.kr",
                "name_value": "www.example.ac.kr",
                "serial_number": "abc",
                "not_before": "2024-01-01T00:00:00",
                "not_after": "2024-12-31T00:00:00",
            }),
            CrtshEntry.model_validate({
                "issuer_ca_id": 2,
                "issuer_name": "test2",
                "common_name": "www.example.ac.kr",
                "name_value": "www.example.ac.kr",
                "serial_number": "def",
                "not_before": "2024-06-01T00:00:00",
                "not_after": "2025-06-01T00:00:00",
            }),
        ]
        domains = collector._extract_domains(entries)
        assert domains == {"www.example.ac.kr"}


class TestCrtshCollectorIntegration:
    """Integration tests with mocked HTTP responses."""

    @respx.mock
    async def test_collect_success(self, db_session):
        fixture_data = load_fixture("crtsh_response.json")
        respx.get("https://crt.sh/").mock(
            return_value=Response(200, json=fixture_data)
        )

        client = AsyncClient()
        collector = CrtshCollector(http_client=client, db_session=db_session, target_domain="example.ac.kr", domain_id=1)
        result = await collector.collect()

        # Should find: www, lib, portal, dev, staging.dev, mail, example.ac.kr itself
        # Should NOT find: evil.example.com, notexample.ac.kr.evil.com
        assert result.source == "crtsh"
        assert result.errors == 0
        assert result.new_assets > 0
        assert result.duration_seconds > 0

    @respx.mock
    async def test_collect_handles_http_error(self, db_session):
        respx.get("https://crt.sh/").mock(
            return_value=Response(500, text="Internal Server Error")
        )

        client = AsyncClient()
        collector = CrtshCollector(http_client=client, db_session=db_session, target_domain="example.ac.kr", domain_id=1)
        result = await collector.collect()

        assert result.errors == 1
        assert "failed" in result.message.lower()
