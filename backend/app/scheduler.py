"""Background scheduler for periodic OSINT collection.

Uses APScheduler to run collectors on configurable intervals.
Creates jobs per (domain, collector) pair for multi-domain support.
After each collection cycle, scores are recalculated automatically.
"""

import logging
from datetime import datetime, timezone

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from sqlalchemy import select

from app.models.domain import Domain, DomainStatus

logger = logging.getLogger(__name__)

# Default collection schedules (cron format)
DEFAULT_SCHEDULES: dict[str, dict] = {
    "crtsh": {"hour": "2", "minute": "0", "day_of_week": "*"},          # Daily 02:00
    "whois_krnic": {"hour": "3", "minute": "0", "day_of_week": "mon"},  # Weekly Monday 03:00
    "shodan": {"hour": "4", "minute": "0", "day_of_week": "wed"},       # Weekly Wednesday 04:00
    "censys": {"hour": "4", "minute": "30", "day_of_week": "thu"},      # Weekly Thursday 04:30
    "github_search": {"hour": "5", "minute": "0", "day_of_week": "*"},  # Daily 05:00
    "google_dork": {"hour": "5", "minute": "30", "day_of_week": "mon,thu"},  # Mon/Thu 05:30
    "abuseipdb": {"hour": "6", "minute": "0", "day_of_week": "*"},      # Daily 06:00
}

scheduler = AsyncIOScheduler(timezone="Asia/Seoul")


async def _run_collector_job(source: str, domain_id: int, target_domain: str) -> None:
    """Execute a single collector as a scheduled job for a specific domain."""
    from app.database import async_session
    from app.services.collector_service import run_collector

    logger.info(f"[Scheduler] Starting scheduled collection: {source} for {target_domain}")
    start = datetime.now(timezone.utc)

    try:
        async with async_session() as db:
            import httpx
            from app.config import settings as _settings
            async with httpx.AsyncClient(timeout=_settings.collector_timeout) as http_client:
                result = await run_collector(
                    source, http_client, db,
                    target_domain=target_domain, domain_id=domain_id,
                )
                logger.info(
                    f"[Scheduler] {source} ({target_domain}) completed: "
                    f"{result.new_assets} new, {result.updated_assets} updated, "
                    f"{result.errors} errors ({result.duration_seconds:.1f}s)"
                )

                # Send Discord notification for new findings
                if result.new_assets > 0 or result.errors > 0:
                    from app.services.notification_service import notify_collection_result
                    await notify_collection_result(source, result, http_client)

    except Exception as e:
        logger.error(f"[Scheduler] {source} ({target_domain}) failed: {e}", exc_info=True)
        # Notify Discord about collector failure
        try:
            import httpx
            async with httpx.AsyncClient(timeout=10.0) as http_client:
                from app.services.notification_service import notify_collector_error
                await notify_collector_error(source, str(e), http_client)
        except Exception:
            pass


async def _nvd_enrichment_job(domain_id: int, target_domain: str) -> None:
    """Enrich CVE threats with NVD data (CVSS, description, software) for a specific domain."""
    from app.database import async_session
    from app.services.nvd_enrichment_service import enrich_threats

    logger.info("[Scheduler] Starting NVD enrichment for %s", target_domain)
    try:
        async with async_session() as db:
            result = await enrich_threats(db, domain_id=domain_id)
            logger.info(
                "[Scheduler] NVD enrichment (%s): %d enriched, %d skipped, %d errors",
                target_domain, result["enriched"], result["skipped"], result["errors"],
            )
    except Exception as e:
        logger.error("[Scheduler] NVD enrichment (%s) failed: %s", target_domain, e, exc_info=True)


async def _validate_threats_job(domain_id: int, target_domain: str) -> None:
    """Cross-source threat validation for a specific domain."""
    from app.database import async_session
    from app.services.threat_validation_service import validate_threats

    logger.info("[Scheduler] Starting threat validation for %s", target_domain)
    try:
        async with async_session() as db:
            result = await validate_threats(db, domain_id=domain_id)
            logger.info(
                "[Scheduler] Validation (%s): %d validated, %d upgraded, %d downgraded",
                target_domain, result["validated"], result["upgraded"], result["downgraded"],
            )
    except Exception as e:
        logger.error("[Scheduler] Validation (%s) failed: %s", target_domain, e, exc_info=True)


async def _recalculate_scores_job(domain_id: int, target_domain: str) -> None:
    """Recalculate asset scores for a specific domain after collection cycle."""
    from app.database import async_session
    from app.services.scoring_service import recalculate_all_scores

    logger.info("[Scheduler] Recalculating scores for %s", target_domain)
    try:
        async with async_session() as db:
            await recalculate_all_scores(db, domain_id=domain_id)
            logger.info("[Scheduler] Score recalculation complete for %s", target_domain)
    except Exception as e:
        logger.error(f"[Scheduler] Score recalculation ({target_domain}) failed: {e}", exc_info=True)


async def _daily_summary_job(domain_id: int, target_domain: str) -> None:
    """Send daily summary to Discord for a specific domain."""
    from app.database import async_session
    from app.services.dashboard_service import get_dashboard_summary

    logger.info("[Scheduler] Generating daily summary for %s", target_domain)
    try:
        async with async_session() as db:
            summary = await get_dashboard_summary(db, domain_id=domain_id)
            import httpx
            async with httpx.AsyncClient(timeout=10.0) as http_client:
                from app.services.notification_service import notify_daily_summary
                await notify_daily_summary(summary, http_client)
    except Exception as e:
        logger.error(f"[Scheduler] Daily summary ({target_domain}) failed: {e}", exc_info=True)


async def _weekly_report_job(domain_id: int, target_domain: str) -> None:
    """Generate weekly report and notify via Discord for a specific domain."""
    from app.database import async_session

    logger.info("[Scheduler] Generating weekly report for %s", target_domain)
    try:
        async with async_session() as db:
            from app.services.report_service import generate_report_data, render_report_markdown
            data = await generate_report_data(db, days=7, domain_id=domain_id)
            md = render_report_markdown(data)
            logger.info(f"[Scheduler] Weekly report ({target_domain}): {len(data['new_threats'])} threats")

            # Send summary to Discord
            import httpx
            async with httpx.AsyncClient(timeout=10.0) as http_client:
                from app.services.notification_service import _send_discord_embed
                summary = data["summary"]
                await _send_discord_embed(
                    title=f"📋 주간 보안 리포트 생성됨 ({target_domain})",
                    description=f"점수: **{summary.get('overall_score', 0)}/100** ({summary.get('grade', 'N/A')})\n"
                                f"신규 위협: {len(data['new_threats'])}건",
                    color=0x3B82F6,
                    fields=[
                        {"name": "도메인", "value": target_domain, "inline": True},
                        {"name": "기간", "value": f"{data['period_start'][:10]} ~ {data['period_end'][:10]}", "inline": True},
                        {"name": "확인", "value": "GET /api/v1/reports/weekly/html", "inline": False},
                    ],
                    http_client=http_client,
                )
    except Exception as e:
        logger.error(f"[Scheduler] Weekly report ({target_domain}) failed: {e}", exc_info=True)


async def setup_scheduler() -> None:
    """Register all scheduled jobs per active domain. Called during app startup."""
    from app.database import async_session

    async with async_session() as db:
        result = await db.execute(
            select(Domain).where(Domain.status == DomainStatus.ACTIVE)
        )
        domains = result.scalars().all()

    if not domains:
        logger.warning("[Scheduler] No active domains found — no jobs registered")
        return

    for domain in domains:
        schedules = domain.schedule_config or DEFAULT_SCHEDULES

        # Collection jobs per (source, domain)
        for source, cron_kwargs in schedules.items():
            if source not in DEFAULT_SCHEDULES:
                continue
            scheduler.add_job(
                _run_collector_job,
                trigger=CronTrigger(**cron_kwargs),
                args=[source, domain.id, domain.name],
                id=f"collector_{source}_{domain.id}",
                name=f"Collect: {source} ({domain.name})",
                replace_existing=True,
            )

        # Per-domain NVD enrichment — daily at 06:30
        scheduler.add_job(
            _nvd_enrichment_job,
            trigger=CronTrigger(hour="6", minute="30"),
            args=[domain.id, domain.name],
            id=f"nvd_enrichment_{domain.id}",
            name=f"NVD CVE enrichment ({domain.name})",
            replace_existing=True,
        )

        # Per-domain cross-source validation — daily at 06:45
        scheduler.add_job(
            _validate_threats_job,
            trigger=CronTrigger(hour="6", minute="45"),
            args=[domain.id, domain.name],
            id=f"validate_threats_{domain.id}",
            name=f"Validate threats ({domain.name})",
            replace_existing=True,
        )

        # Per-domain score recalculation — daily at 07:00
        scheduler.add_job(
            _recalculate_scores_job,
            trigger=CronTrigger(hour="7", minute="0"),
            args=[domain.id, domain.name],
            id=f"recalculate_scores_{domain.id}",
            name=f"Recalculate scores ({domain.name})",
            replace_existing=True,
        )

        # Per-domain daily summary — daily at 20:00
        scheduler.add_job(
            _daily_summary_job,
            trigger=CronTrigger(hour="20", minute="0"),
            args=[domain.id, domain.name],
            id=f"daily_summary_{domain.id}",
            name=f"Daily summary ({domain.name})",
            replace_existing=True,
        )

        # Per-domain weekly report — every Monday at 09:00
        scheduler.add_job(
            _weekly_report_job,
            trigger=CronTrigger(hour="9", minute="0", day_of_week="mon"),
            args=[domain.id, domain.name],
            id=f"weekly_report_{domain.id}",
            name=f"Weekly report ({domain.name})",
            replace_existing=True,
        )

    logger.info(
        "[Scheduler] Registered %d jobs for %d domain(s)",
        len(scheduler.get_jobs()), len(domains),
    )


def get_jobs_info() -> list[dict]:
    """Return info about all scheduled jobs."""
    jobs = []
    for job in scheduler.get_jobs():
        jobs.append({
            "id": job.id,
            "name": job.name,
            "next_run": job.next_run_time.isoformat() if job.next_run_time else None,
            "trigger": str(job.trigger),
        })
    return jobs
