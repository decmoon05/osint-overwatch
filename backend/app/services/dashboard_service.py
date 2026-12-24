"""Dashboard service — aggregates data for frontend Tier 1 and Tier 3."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset, AssetType
from app.models.domain import Domain
from app.models.score_history import ScoreHistory
from app.models.threat import Threat, ThreatSeverity
from app.services.scoring_service import calculate_asset_score, get_overall_score


async def get_dashboard_summary(db: AsyncSession, domain_id: int | None = None) -> dict:
    """Tier 1 data: traffic light, score gauge, key metrics."""
    score_info = await get_overall_score(db, domain_id=domain_id)

    asset_count_q = select(func.count(Asset.id))
    if domain_id is not None:
        asset_count_q = asset_count_q.where(Asset.domain_id == domain_id)
    total_assets = (await db.execute(asset_count_q)).scalar() or 0

    threat_count_q = select(func.count(Threat.id)).where(Threat.resolved_at.is_(None))
    if domain_id is not None:
        threat_count_q = threat_count_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    unresolved_threats = (await db.execute(threat_count_q)).scalar() or 0

    cutoff_24h = datetime.now(timezone.utc) - timedelta(hours=24)
    subdomain_q = select(func.count(Asset.id)).where(
        Asset.asset_type == AssetType.DOMAIN,
        Asset.created_at >= cutoff_24h,
    )
    if domain_id is not None:
        subdomain_q = subdomain_q.where(Asset.domain_id == domain_id)
    new_subdomains_24h = (await db.execute(subdomain_q)).scalar() or 0

    # Threat counts by severity
    severity_counts = {}
    for sev in ThreatSeverity:
        sev_q = select(func.count(Threat.id)).where(
            Threat.severity == sev,
            Threat.resolved_at.is_(None),
        )
        if domain_id is not None:
            sev_q = sev_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
        count = (await db.execute(sev_q)).scalar() or 0
        severity_counts[sev.value] = count

    return {
        **score_info,
        "total_assets": total_assets,
        "unresolved_threats": unresolved_threats,
        "new_subdomains_24h": new_subdomains_24h,
        "threat_count_by_severity": severity_counts,
    }


async def get_top_vulnerable_assets(db: AsyncSession, limit: int = 5, domain_id: int | None = None) -> list[dict]:
    """Tier 3 data: top assets ranked by threat count and score (worst first)."""
    # Get assets with unresolved threats, grouped by asset_id
    top_q = (
        select(
            Threat.asset_id,
            func.count(Threat.id).label("threat_count"),
        )
        .where(Threat.resolved_at.is_(None))
    )
    if domain_id is not None:
        top_q = top_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    top_q = top_q.group_by(Threat.asset_id).order_by(func.count(Threat.id).desc()).limit(limit)
    result = await db.execute(top_q)
    rows = result.all()

    assets = []
    for rank, (asset_id, threat_count) in enumerate(rows, 1):
        asset = (await db.execute(
            select(Asset).where(Asset.id == asset_id)
        )).scalar_one_or_none()
        if not asset:
            continue

        score = await calculate_asset_score(db, asset_id)
        assets.append({
            "rank": rank,
            "asset": asset.value,
            "type": asset.asset_type.value,
            "threats": threat_count,
            "score": score,
        })

    # Sort by score ascending (worst first)
    assets.sort(key=lambda a: a["score"])
    for i, a in enumerate(assets, 1):
        a["rank"] = i

    return assets


async def get_threat_map_data(db: AsyncSession, domain_id: int | None = None) -> dict:
    """Tier 2 data: geo-located threats for the global threat map."""
    # Load campus coordinates from Domain metadata if domain_id provided
    campus = {"lat": 37.5665, "lng": 126.9780}  # default map center (Seoul)
    if domain_id is not None:
        domain = await db.get(Domain, domain_id)
        if domain and domain.metadata_:
            campus_meta = domain.metadata_.get("campus", {})
            if campus_meta.get("lat") and campus_meta.get("lng"):
                campus = {"lat": campus_meta["lat"], "lng": campus_meta["lng"]}

    # Get unresolved threats with their associated assets
    map_q = (
        select(Threat, Asset)
        .join(Asset, Threat.asset_id == Asset.id)
        .where(
            Threat.resolved_at.is_(None),
            Asset.asset_type == AssetType.IP_ADDRESS,
        )
    )
    if domain_id is not None:
        map_q = map_q.where(Asset.domain_id == domain_id)
    result = await db.execute(map_q)
    rows = result.all()

    threats = []
    seen_ips = set()
    for threat, asset in rows:
        ip = asset.value
        if ip in seen_ips:
            continue

        # Extract geo data from asset metadata
        # Sources: Censys enrichment, Shodan location, or AbuseIPDB
        meta = asset.metadata_ or {}
        geo = meta.get("censys_geo", {})
        lat = geo.get("latitude") or meta.get("latitude")
        lng = geo.get("longitude") or meta.get("longitude")
        country = geo.get("country_code") or meta.get("country_code", "")

        # Fall back to AbuseIPDB country if no geo
        if not lat or not lng:
            abuse = meta.get("abuseipdb", {})
            country = country or abuse.get("countryCode", "")
            # Skip if no geo coordinates at all
            continue

        seen_ips.add(ip)
        threats.append({
            "ip": ip,
            "lat": lat,
            "lng": lng,
            "severity": threat.severity.value,
            "source": threat.source,
            "country": country,
            "title": threat.title,
        })

    return {"campus": campus, "threats": threats}


async def get_score_history(db: AsyncSession, days: int = 7, domain_id: int | None = None) -> list[dict]:
    """Tier 3 data: time-series score for charts."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    history_q = select(ScoreHistory).where(ScoreHistory.calculated_at >= cutoff)
    if domain_id is not None:
        history_q = history_q.join(Asset, ScoreHistory.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    history_q = history_q.order_by(ScoreHistory.calculated_at.asc())
    result = await db.execute(history_q)
    entries = result.scalars().all()

    return [
        {
            "asset_id": e.asset_id,
            "score": e.score,
            "threat_count": e.threat_count,
            "calculated_at": e.calculated_at.isoformat() if e.calculated_at else None,
        }
        for e in entries
    ]
