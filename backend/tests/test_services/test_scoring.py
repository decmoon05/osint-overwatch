"""Tests for threat scoring service."""

from datetime import datetime, timedelta, timezone

import pytest

from app.models.asset import Asset, AssetStatus, AssetType
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity
from app.services.scoring_service import (
    calculate_asset_score,
    calculate_staleness_multiplier,
    compute_final_deduction,
    recalculate_all_scores,
    score_to_grade,
)


class TestStalenessMultiplier:
    def test_fresh_finding(self):
        recent = datetime.now(timezone.utc) - timedelta(days=1)
        assert calculate_staleness_multiplier(recent) == 1.0

    def test_one_week_old(self):
        old = datetime.now(timezone.utc) - timedelta(days=14)
        assert calculate_staleness_multiplier(old) == 0.8

    def test_one_month_old(self):
        old = datetime.now(timezone.utc) - timedelta(days=45)
        assert calculate_staleness_multiplier(old) == 0.5

    def test_very_old(self):
        old = datetime.now(timezone.utc) - timedelta(days=120)
        assert calculate_staleness_multiplier(old) == 0.2


class TestScoreToGrade:
    def test_critical(self):
        assert score_to_grade(0) == "CRITICAL"
        assert score_to_grade(39) == "CRITICAL"

    def test_high(self):
        assert score_to_grade(40) == "HIGH"
        assert score_to_grade(64) == "HIGH"

    def test_medium(self):
        assert score_to_grade(65) == "MEDIUM"
        assert score_to_grade(84) == "MEDIUM"

    def test_low(self):
        assert score_to_grade(85) == "LOW"
        assert score_to_grade(100) == "LOW"


class TestAssetScoring:
    async def test_asset_with_no_threats_scores_100(self, db_session):
        asset = Asset(
            asset_type=AssetType.DOMAIN,
            value="safe.example.ac.kr",
            normalized_value="safe.example.ac.kr",
            source="test",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        score = await calculate_asset_score(db_session, asset.id)
        assert score == 100

    async def test_asset_with_critical_threat(self, db_session):
        asset = Asset(
            asset_type=AssetType.DOMAIN,
            value="vuln.example.ac.kr",
            normalized_value="vuln.example.ac.kr",
            source="test",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        threat = Threat(
            asset_id=asset.id,
            title="RCE vulnerability",
            severity=ThreatSeverity.CRITICAL,
            base_deduction=35,
            exploit_multiplier=1.5,
            staleness_multiplier=1.0,
            final_deduction=52.5,
            confidence=ThreatConfidence.CONFIRMED,
            source="test",
        )
        db_session.add(threat)
        await db_session.flush()

        score = await calculate_asset_score(db_session, asset.id)
        assert score < 65  # Should be critical or high

    async def test_recalculate_all(self, db_session):
        asset = Asset(
            asset_type=AssetType.DOMAIN,
            value="test.example.ac.kr",
            normalized_value="test.example.ac.kr",
            source="test",
            status=AssetStatus.IDENTIFIED,
            domain_id=1,
        )
        db_session.add(asset)
        await db_session.flush()

        results = await recalculate_all_scores(db_session)
        assert asset.id in results
        assert results[asset.id]["score"] == 100
        assert results[asset.id]["grade"] == "LOW"
