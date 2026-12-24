"""Fill an empty database with made-up data so the dashboard can be tried without API keys.

Usage: python -m app.demo_seed

Every host, address and finding below is fictional. Addresses come from the
ranges reserved for documentation (RFC 5737).
"""

import asyncio
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from app.database import async_session
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.domain import Domain, DomainStatus
from app.models.score_history import ScoreHistory
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity

DEMO_DOMAIN = "example.ac.kr"

# (type, value, source, latitude, longitude)
ASSETS = [
    (AssetType.DOMAIN, "www.example.ac.kr", "crtsh", None, None),
    (AssetType.DOMAIN, "lib.example.ac.kr", "crtsh", None, None),
    (AssetType.DOMAIN, "old-lab.example.ac.kr", "crtsh", None, None),
    (AssetType.DOMAIN, "dev.example.ac.kr", "crtsh", None, None),
    (AssetType.IP_RANGE, "203.0.113.0/24", "whois_krnic", None, None),
    (AssetType.IP_ADDRESS, "203.0.113.21", "shodan", 37.57, 126.98),
    (AssetType.IP_ADDRESS, "203.0.113.58", "shodan", 35.18, 129.08),
    (AssetType.IP_ADDRESS, "203.0.113.77", "censys", 36.35, 127.38),
    (AssetType.CODE_REPO, "demo-student/lab-homework", "github_search", None, None),
]

# (asset, title, description, severity, deduction, confidence, source, days ago)
THREATS = [
    ("203.0.113.21", "Database port exposed (3306)", "MySQL banner visible in public scan data.",
     ThreatSeverity.CRITICAL, 32, ThreatConfidence.CONFIRMED, "shodan", 1),
    ("203.0.113.21", "Outdated web server banner", "Version string matches known vulnerable releases.",
     ThreatSeverity.HIGH, 20, ThreatConfidence.CONFIRMED, "shodan", 2),
    ("203.0.113.58", "Remote desktop exposed (3389)", "RDP service visible in public scan data.",
     ThreatSeverity.HIGH, 22, ThreatConfidence.CONFIRMED, "shodan", 3),
    ("203.0.113.77", "Address reported for abuse", "Community reports for repeated login attempts.",
     ThreatSeverity.MEDIUM, 8, ThreatConfidence.UNCONFIRMED, "abuseipdb", 4),
    ("old-lab.example.ac.kr", "Directory listing indexed", "Search engine shows an open file listing.",
     ThreatSeverity.HIGH, 18, ThreatConfidence.UNCONFIRMED, "google_dork", 5),
    ("dev.example.ac.kr", "Debug page indexed", "Search engine shows a debug page.",
     ThreatSeverity.MEDIUM, 7, ThreatConfidence.UNCONFIRMED, "google_dork", 5),
    ("demo-student/lab-homework", "Password in public code", "A config file holds what looks like a password.",
     ThreatSeverity.CRITICAL, 35, ThreatConfidence.CONFIRMED, "github_search", 6),
]


async def seed() -> None:
    now = datetime.now(timezone.utc)
    async with async_session() as db:
        if (await db.execute(select(func.count(Asset.id)))).scalar():
            print("The database already has assets. Nothing was added.")
            return

        domain = (await db.execute(select(Domain).where(Domain.name == DEMO_DOMAIN))).scalar_one_or_none()
        if domain is None:
            domain = Domain(name=DEMO_DOMAIN, display_name="Example University", status=DomainStatus.ACTIVE)
            db.add(domain)
            await db.flush()

        assets: dict[str, Asset] = {}
        for asset_type, value, source, lat, lng in ASSETS:
            metadata = {"demo": True}
            if lat is not None:
                metadata |= {"latitude": lat, "longitude": lng, "country_code": "KR"}
            assets[value] = Asset(
                domain_id=domain.id, asset_type=asset_type, value=value, normalized_value=value,
                source=source, status=AssetStatus.IDENTIFIED, metadata_=metadata,
            )
        db.add_all(assets.values())
        await db.flush()

        for value, title, description, severity, deduction, confidence, source, days in THREATS:
            db.add(Threat(
                asset_id=assets[value].id, title=title, description=description, severity=severity,
                base_deduction=deduction, final_deduction=deduction, confidence=confidence,
                source=source, source_data={"demo": True}, detected_at=now - timedelta(days=days),
            ))

        for days_ago in range(7):
            db.add(ScoreHistory(
                asset_id=assets["203.0.113.21"].id, score=48 + days_ago * 5, threat_count=max(1, 7 - days_ago),
                calculated_at=now - timedelta(days=days_ago),
            ))
        await db.commit()
        print(f"Added {len(assets)} demo assets and {len(THREATS)} demo threats.")


if __name__ == "__main__":
    asyncio.run(seed())
