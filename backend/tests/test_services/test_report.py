"""Tests for report generation service."""

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset, AssetType, AssetStatus
from app.models.threat import Threat, ThreatSeverity, ThreatConfidence
from app.services.report_service import (
    generate_report_data,
    render_report_html,
    render_report_markdown,
)


@pytest.mark.asyncio
async def test_generate_report_empty_db(db_session: AsyncSession):
    """Generates report with no data — should not crash."""
    data = await generate_report_data(db_session, days=7)
    assert "summary" in data
    assert "new_threats" in data
    assert "top_assets" in data
    assert "collector_stats" in data
    assert "recommendations" in data
    assert data["period_days"] == 7


@pytest.mark.asyncio
async def test_generate_report_with_data(db_session: AsyncSession):
    """Generates report with real threat data."""
    asset = Asset(
        asset_type=AssetType.DOMAIN,
        value="test.example.ac.kr",
        normalized_value="test.example.ac.kr",
        source="crtsh",
        status=AssetStatus.IDENTIFIED,
        domain_id=1,
    )
    db_session.add(asset)
    await db_session.flush()

    threat = Threat(
        asset_id=asset.id,
        title="Test threat",
        severity=ThreatSeverity.HIGH,
        base_deduction=22,
        final_deduction=22.0,
        confidence=ThreatConfidence.UNCONFIRMED,
        source="shodan",
    )
    db_session.add(threat)
    await db_session.commit()

    data = await generate_report_data(db_session, days=7)
    assert len(data["new_threats"]) == 1
    assert data["new_threats"][0]["title"] == "Test threat"
    assert data["new_threats"][0]["severity"] == "high"


def test_render_markdown():
    """Markdown rendering produces valid output."""
    data = {
        "generated_at": "2026-03-25T12:00:00",
        "period_start": "2026-03-18T12:00:00",
        "period_end": "2026-03-25T12:00:00",
        "period_days": 7,
        "summary": {
            "overall_score": 75,
            "grade": "MEDIUM",
            "total_assets": 50,
            "unresolved_threats": 10,
            "new_subdomains_24h": 3,
        },
        "new_threats": [
            {
                "id": 1,
                "title": "SSH 포트 노출",
                "severity": "high",
                "source": "shodan",
                "confidence": "unconfirmed",
                "detected_at": "2026-03-20T10:00:00",
            }
        ],
        "period_severity": {"critical": 0, "high": 1, "medium": 0},
        "top_assets": [
            {"rank": 1, "asset": "test.example.ac.kr", "type": "domain", "threats": 3, "score": 40},
        ],
        "collector_stats": [
            {"source": "crtsh", "calls": 5, "errors": 0},
        ],
        "recommendations": ["주간 리포트에 포함하여 추적하십시오"],
    }

    md = render_report_markdown(data)
    assert "OSINT Overwatch 주간 보안 리포트" in md
    assert "75/100" in md
    assert "SSH 포트 노출" in md
    assert "test.example.ac.kr" in md


def test_render_html():
    """HTML rendering produces valid output."""
    data = {
        "generated_at": "2026-03-25T12:00:00",
        "period_start": "2026-03-18T12:00:00",
        "period_end": "2026-03-25T12:00:00",
        "period_days": 7,
        "summary": {
            "overall_score": 85,
            "grade": "LOW",
            "total_assets": 20,
            "unresolved_threats": 2,
            "new_subdomains_24h": 0,
        },
        "new_threats": [],
        "period_severity": {"critical": 0, "high": 0, "medium": 2},
        "top_assets": [],
        "collector_stats": [],
        "recommendations": ["모니터링을 계속하십시오"],
    }

    html = render_report_html(data)
    assert "<!DOCTYPE html>" in html
    assert "85/100" in html
    assert "LOW" in html
