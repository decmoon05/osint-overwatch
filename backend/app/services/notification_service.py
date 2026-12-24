"""Discord webhook notification service.

Sends alerts for:
- New threat findings (CRITICAL/HIGH only)
- Collector errors (API failures, credit exhaustion)
- Daily summary (overall security posture)
- Score grade changes
"""

import logging
from datetime import datetime, timezone

import httpx

from app.config import settings

logger = logging.getLogger(__name__)

# Discord embed colors by severity
SEVERITY_COLORS = {
    "critical": 0xEF4444,  # Red
    "high": 0xF97316,      # Orange
    "medium": 0xEAB308,    # Yellow
    "info": 0x3B82F6,      # Blue
    "success": 0x22C55E,   # Green
    "error": 0xDC2626,     # Dark red
}

GRADE_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🟢",
}


async def _send_discord_embed(
    title: str,
    description: str,
    color: int,
    fields: list[dict] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> bool:
    """Send a Discord webhook message with embed."""
    if not settings.discord_webhook_url:
        logger.debug("[Discord] No webhook URL configured, skipping notification")
        return False

    embed = {
        "title": title,
        "description": description,
        "color": color,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "footer": {"text": "OSINT Overwatch"},
    }
    if fields:
        embed["fields"] = fields

    payload = {"embeds": [embed]}

    try:
        if http_client:
            resp = await http_client.post(settings.discord_webhook_url, json=payload)
        else:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(settings.discord_webhook_url, json=payload)

        if resp.status_code in (200, 204):
            logger.info(f"[Discord] Sent: {title}")
            return True
        else:
            logger.warning(f"[Discord] Failed ({resp.status_code}): {resp.text[:200]}")
            return False
    except Exception as e:
        logger.error(f"[Discord] Error sending notification: {e}")
        return False


async def notify_collection_result(
    source: str,
    result,
    http_client: httpx.AsyncClient | None = None,
) -> bool:
    """Notify about collector results (new findings or errors)."""
    if result.errors > 0:
        return await _send_discord_embed(
            title=f"⚠️ 수집기 경고: {source}",
            description=f"{result.errors}개 에러 발생",
            color=SEVERITY_COLORS["error"],
            fields=[
                {"name": "신규 자산", "value": str(result.new_assets), "inline": True},
                {"name": "업데이트", "value": str(result.updated_assets), "inline": True},
                {"name": "에러", "value": str(result.errors), "inline": True},
                {"name": "소요 시간", "value": f"{result.duration_seconds:.1f}s", "inline": True},
            ],
            http_client=http_client,
        )

    if result.new_assets > 0:
        return await _send_discord_embed(
            title=f"🔍 새 자산 발견: {source}",
            description=f"{result.new_assets}개 신규 자산 수집됨",
            color=SEVERITY_COLORS["info"],
            fields=[
                {"name": "신규", "value": str(result.new_assets), "inline": True},
                {"name": "업데이트", "value": str(result.updated_assets), "inline": True},
                {"name": "소요 시간", "value": f"{result.duration_seconds:.1f}s", "inline": True},
            ],
            http_client=http_client,
        )

    return False


async def notify_collector_error(
    source: str,
    error_message: str,
    http_client: httpx.AsyncClient | None = None,
) -> bool:
    """Notify about collector failure."""
    return await _send_discord_embed(
        title=f"🚨 수집기 실패: {source}",
        description=f"```{error_message[:500]}```",
        color=SEVERITY_COLORS["error"],
        http_client=http_client,
    )


async def notify_daily_summary(
    summary: dict,
    http_client: httpx.AsyncClient | None = None,
) -> bool:
    """Send daily security posture summary."""
    grade = summary.get("grade", "N/A")
    emoji = GRADE_EMOJI.get(grade, "⚪")
    score = summary.get("overall_score", 0)
    severity_counts = summary.get("threat_count_by_severity", {})

    return await _send_discord_embed(
        title=f"{emoji} 일일 보안 요약 — {grade}",
        description=f"전체 보안 점수: **{score}/100**",
        color=SEVERITY_COLORS.get(grade.lower(), SEVERITY_COLORS["info"]),
        fields=[
            {"name": "전체 자산", "value": str(summary.get("total_assets", 0)), "inline": True},
            {"name": "미해결 위협", "value": str(summary.get("unresolved_threats", 0)), "inline": True},
            {"name": "24h 신규 도메인", "value": str(summary.get("new_subdomains_24h", 0)), "inline": True},
            {"name": "CRITICAL", "value": str(severity_counts.get("critical", 0)), "inline": True},
            {"name": "HIGH", "value": str(severity_counts.get("high", 0)), "inline": True},
            {"name": "MEDIUM", "value": str(severity_counts.get("medium", 0)), "inline": True},
        ],
        http_client=http_client,
    )


async def notify_grade_change(
    old_grade: str,
    new_grade: str,
    score: int,
    http_client: httpx.AsyncClient | None = None,
) -> bool:
    """Notify when overall security grade changes."""
    old_emoji = GRADE_EMOJI.get(old_grade, "⚪")
    new_emoji = GRADE_EMOJI.get(new_grade, "⚪")

    return await _send_discord_embed(
        title=f"📊 보안 등급 변경: {old_emoji} {old_grade} → {new_emoji} {new_grade}",
        description=f"현재 점수: **{score}/100**",
        color=SEVERITY_COLORS.get(new_grade.lower(), SEVERITY_COLORS["info"]),
        http_client=http_client,
    )
