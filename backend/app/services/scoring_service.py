"""NIST Cybersecurity Framework scoring engine.

5-category weighted scoring:
  IDENTIFY (15%) — asset coverage & discovery
  PROTECT  (25%) — vulnerability severity with diminishing returns
  DETECT   (20%) — collector coverage & recency
  RESPOND  (25%) — threat resolution rate & speed
  RECOVER  (15%) — score improvement trend
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_call_log import APICallLog
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.score_history import ScoreHistory
from app.models.threat import Threat, ThreatSeverity

# ── Grade mapping ──

GRADE_RANGES = [
    (0, 39, "CRITICAL"),
    (40, 64, "HIGH"),
    (65, 84, "MEDIUM"),
    (85, 100, "LOW"),
]

TRAFFIC_LIGHTS = {
    "CRITICAL": "red",
    "HIGH": "orange",
    "MEDIUM": "yellow",
    "LOW": "green",
}

# ── Category weights ──

WEIGHTS = {
    "identify": 0.15,
    "protect": 0.25,
    "detect": 0.20,
    "respond": 0.25,
    "recover": 0.15,
}

# ── Asset importance weights ──

ASSET_WEIGHTS = {
    AssetType.DOMAIN: 1.5,
    AssetType.IP_ADDRESS: 1.3,
    AssetType.IP_RANGE: 1.2,
    AssetType.CODE_REPO: 1.0,
    AssetType.DOCUMENT: 0.7,
}

# ── Threat categories for diminishing returns ──

THREAT_CATEGORIES = {
    "rce": ["CVE", "remote code", "buffer overflow", "command injection"],
    "data_exposure": ["코드 유출", "code leak", "민감 파일", "SQL", ".bak", ".env"],
    "access_control": ["관리자", "admin", "login", "manage", "인증"],
    "info_disclosure": ["에러", "디버그", "debug", "traceback", "phpinfo"],
    "config": ["포트", "port", "SSL", "TLS", "인증서"],
}

TOTAL_COLLECTORS = 7


def score_to_grade(score: int) -> str:
    for low, high, grade in GRADE_RANGES:
        if low <= score <= high:
            return grade
    return "LOW"


def _categorize_threat(threat: Threat) -> str:
    """Classify a threat into a category for diminishing returns."""
    title_lower = (threat.title or "").lower()
    desc_lower = (threat.description or "").lower()
    combined = f"{title_lower} {desc_lower}"

    for category, keywords in THREAT_CATEGORIES.items():
        for kw in keywords:
            if kw.lower() in combined:
                return category
    return "other"


def calculate_staleness_multiplier(detected_at: datetime) -> float:
    """Stale threats get reduced deduction."""
    now = datetime.now(timezone.utc)
    if detected_at.tzinfo is None:
        detected_at = detected_at.replace(tzinfo=timezone.utc)
    age = now - detected_at

    if age <= timedelta(days=7):
        return 1.0
    elif age <= timedelta(days=30):
        return 0.8
    elif age <= timedelta(days=90):
        return 0.5
    else:
        return 0.2


def compute_final_deduction(threat: Threat) -> float:
    staleness = calculate_staleness_multiplier(threat.detected_at)
    base = float(threat.base_deduction) * float(threat.exploit_multiplier) * staleness
    # 교차 소스 검증 반영: 낮은 validation_score 위협은 영향 감소
    validation = float(getattr(threat, "validation_score", 0.5) or 0.5)
    return base * validation


# ═══════════════════════════════════════════════
# NIST Category Scorers
# ═══════════════════════════════════════════════


async def _score_identify(db: AsyncSession, domain_id: int | None = None) -> dict:
    """IDENTIFY: How well do we know our assets?"""
    total_q = select(func.count(Asset.id))
    analyzed_q = select(func.count(Asset.id)).where(
        Asset.status.in_([AssetStatus.ANALYZED, AssetStatus.VERIFIED])
    )
    sources_q = select(func.count(func.distinct(Asset.source)))
    if domain_id is not None:
        total_q = total_q.where(Asset.domain_id == domain_id)
        analyzed_q = analyzed_q.where(Asset.domain_id == domain_id)
        sources_q = sources_q.where(Asset.domain_id == domain_id)

    total = (await db.execute(total_q)).scalar() or 0
    analyzed = (await db.execute(analyzed_q)).scalar() or 0
    sources = (await db.execute(sources_q)).scalar() or 0
    source_bonus = min(35, sources * 5)

    coverage = (analyzed / max(total, 1)) * 100
    score = min(100, int(coverage + source_bonus))

    return {
        "score": score,
        "weight": WEIGHTS["identify"],
        "detail": f"{analyzed}/{total} assets analyzed, {sources} sources active",
    }


async def _score_protect(db: AsyncSession, domain_id: int | None = None) -> dict:
    """PROTECT: How well are we protected against threats?

    Uses diminishing returns: same-category threats have reduced impact.
    First threat: 100%, second: 50%, third+: 25%.
    """
    protect_q = select(Threat).where(Threat.resolved_at.is_(None))
    if domain_id is not None:
        protect_q = protect_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    threats = (await db.execute(protect_q)).scalars().all()

    if not threats:
        return {
            "score": 100,
            "weight": WEIGHTS["protect"],
            "detail": "No unresolved threats",
        }

    # Group by category
    grouped: dict[str, list[Threat]] = defaultdict(list)
    for t in threats:
        cat = _categorize_threat(t)
        grouped[cat].append(t)

    # Calculate diminished deductions
    total_deduction = 0.0
    for category, cat_threats in grouped.items():
        # Sort by deduction descending (worst first)
        sorted_threats = sorted(cat_threats, key=lambda t: compute_final_deduction(t), reverse=True)
        for i, t in enumerate(sorted_threats):
            if i == 0:
                diminishing = 1.0
            elif i == 1:
                diminishing = 0.5
            elif i < 5:
                diminishing = 0.25
            else:
                diminishing = 0.1  # 5th+ threat in same category: minimal impact
            total_deduction += compute_final_deduction(t) * diminishing

    # Cap at 100
    score = max(0, int(100 - total_deduction))

    return {
        "score": score,
        "weight": WEIGHTS["protect"],
        "detail": f"{len(threats)} unresolved threats, {len(grouped)} categories",
    }


async def _score_detect(db: AsyncSession, domain_id: int | None = None) -> dict:
    """DETECT: How well is our monitoring working?"""
    # Count unique sources that have produced assets (= active collectors)
    detect_sources_q = select(func.count(func.distinct(Asset.source)))
    if domain_id is not None:
        detect_sources_q = detect_sources_q.where(Asset.domain_id == domain_id)
    active_sources = (await db.execute(detect_sources_q)).scalar() or 0
    collector_coverage = (active_sources / TOTAL_COLLECTORS) * 60

    # Recency bonus: when was the last successful API call?
    last_call = (await db.execute(
        select(func.max(APICallLog.called_at)).where(
            APICallLog.response_status < 400
        )
    )).scalar()

    recency_bonus = 0
    recency_text = "no recent scans"
    if last_call:
        if last_call.tzinfo is None:
            last_call = last_call.replace(tzinfo=timezone.utc)
        age = datetime.now(timezone.utc) - last_call
        if age < timedelta(hours=1):
            recency_bonus = 40
            recency_text = "last scan <1h ago"
        elif age < timedelta(hours=24):
            recency_bonus = 25
            recency_text = "last scan <24h ago"
        elif age < timedelta(days=7):
            recency_bonus = 10
            recency_text = "last scan <7d ago"

    score = min(100, int(collector_coverage + recency_bonus))

    return {
        "score": score,
        "weight": WEIGHTS["detect"],
        "detail": f"{active_sources}/{TOTAL_COLLECTORS} collectors, {recency_text}",
    }


async def _score_respond(db: AsyncSession, domain_id: int | None = None) -> dict:
    """RESPOND: How well are we handling detected threats?"""
    total_q = select(func.count(Threat.id))
    resolved_q = select(func.count(Threat.id)).where(Threat.resolved_at.is_not(None))
    if domain_id is not None:
        total_q = total_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
        resolved_q = resolved_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    total = (await db.execute(total_q)).scalar() or 0
    resolved = (await db.execute(resolved_q)).scalar() or 0

    if total == 0:
        return {
            "score": 50,
            "weight": WEIGHTS["respond"],
            "detail": "No threats to respond to",
        }

    resolution_rate = resolved / total

    # Average resolution time bonus
    speed_bonus = 0
    if resolved > 0:
        avg_q = select(
            func.avg(
                func.extract("epoch", Threat.resolved_at - Threat.detected_at) / 86400
            )
        ).where(Threat.resolved_at.is_not(None))
        if domain_id is not None:
            avg_q = avg_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
        avg_time = (await db.execute(avg_q)).scalar()

        if avg_time is not None:
            if avg_time < 1:
                speed_bonus = 30
            elif avg_time < 7:
                speed_bonus = 20
            elif avg_time < 30:
                speed_bonus = 10

    score = min(100, int(resolution_rate * 70 + speed_bonus))

    return {
        "score": score,
        "weight": WEIGHTS["respond"],
        "detail": f"{resolved}/{total} resolved ({int(resolution_rate * 100)}%)",
    }


async def _score_recover(db: AsyncSession, domain_id: int | None = None) -> dict:
    """RECOVER: Is our security posture improving?"""
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)

    # Get daily average scores
    recover_q = (
        select(
            func.date(ScoreHistory.calculated_at).label("day"),
            func.avg(ScoreHistory.score).label("avg_score"),
        )
        .where(ScoreHistory.calculated_at >= cutoff)
    )
    if domain_id is not None:
        recover_q = recover_q.join(Asset, ScoreHistory.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    recover_q = recover_q.group_by("day").order_by("day")
    result = await db.execute(recover_q)
    daily_scores = [(row.day, float(row.avg_score)) for row in result.all()]

    if len(daily_scores) < 2:
        return {
            "score": 50,
            "weight": WEIGHTS["recover"],
            "detail": "Insufficient history data",
        }

    trend = daily_scores[-1][1] - daily_scores[0][1]

    if trend > 10:
        score = 100
        text = "significant improvement"
    elif trend > 0:
        score = 80
        text = "slight improvement"
    elif trend > -5:
        score = 60
        text = "stable"
    elif trend > -10:
        score = 40
        text = "slight decline"
    else:
        score = 20
        text = "significant decline"

    return {
        "score": score,
        "weight": WEIGHTS["recover"],
        "detail": f"7-day trend: {text} ({trend:+.1f})",
    }


# ═══════════════════════════════════════════════
# Public API
# ═══════════════════════════════════════════════


async def get_score_breakdown(db: AsyncSession, domain_id: int | None = None) -> dict:
    """Full NIST 5-category score breakdown."""
    categories = {
        "identify": await _score_identify(db, domain_id=domain_id),
        "protect": await _score_protect(db, domain_id=domain_id),
        "detect": await _score_detect(db, domain_id=domain_id),
        "respond": await _score_respond(db, domain_id=domain_id),
        "recover": await _score_recover(db, domain_id=domain_id),
    }

    overall = sum(
        cat["score"] * cat["weight"]
        for cat in categories.values()
    )
    overall_score = int(round(overall))
    grade = score_to_grade(overall_score)

    return {
        "overall_score": overall_score,
        "grade": grade,
        "traffic_light": TRAFFIC_LIGHTS.get(grade, "green"),
        "categories": categories,
    }


async def get_overall_score(db: AsyncSession, domain_id: int | None = None) -> dict:
    """Calculate organization-wide aggregate score (NIST weighted)."""
    breakdown = await get_score_breakdown(db, domain_id=domain_id)
    return {
        "overall_score": breakdown["overall_score"],
        "grade": breakdown["grade"],
        "traffic_light": breakdown["traffic_light"],
    }


async def calculate_asset_score(db: AsyncSession, asset_id: int) -> int:
    """Calculate current security score for a single asset (with diminishing returns)."""
    threats = (await db.execute(
        select(Threat).where(
            Threat.asset_id == asset_id,
            Threat.resolved_at.is_(None),
        )
    )).scalars().all()

    if not threats:
        return 100

    # Get asset type for weight
    asset = (await db.execute(
        select(Asset).where(Asset.id == asset_id)
    )).scalar_one_or_none()
    asset_weight = ASSET_WEIGHTS.get(asset.asset_type, 1.0) if asset else 1.0

    # Diminishing returns by category
    grouped: dict[str, list[Threat]] = defaultdict(list)
    for t in threats:
        grouped[_categorize_threat(t)].append(t)

    total_deduction = 0.0
    for cat_threats in grouped.values():
        sorted_threats = sorted(cat_threats, key=lambda t: compute_final_deduction(t), reverse=True)
        for i, t in enumerate(sorted_threats):
            if i == 0:
                dim = 1.0
            elif i == 1:
                dim = 0.5
            elif i < 5:
                dim = 0.25
            else:
                dim = 0.1
            total_deduction += compute_final_deduction(t) * dim

    return max(0, int(100 - total_deduction * asset_weight))


async def recalculate_all_scores(db: AsyncSession, domain_id: int | None = None) -> dict:
    """Recalculate scores for all assets and store in score_history."""
    asset_q = select(Asset)
    if domain_id is not None:
        asset_q = asset_q.where(Asset.domain_id == domain_id)
    assets = (await db.execute(asset_q)).scalars().all()
    results = {}

    for asset in assets:
        score = await calculate_asset_score(db, asset.id)

        threat_count = (await db.execute(
            select(func.count(Threat.id)).where(
                Threat.asset_id == asset.id,
                Threat.resolved_at.is_(None),
            )
        )).scalar() or 0

        entry = ScoreHistory(
            asset_id=asset.id,
            score=score,
            threat_count=threat_count,
        )
        db.add(entry)

        results[asset.id] = {
            "score": score,
            "grade": score_to_grade(score),
            "threats": threat_count,
        }

    await db.commit()
    return results
