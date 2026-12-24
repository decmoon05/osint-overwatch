"""Scheduler API endpoints — manage periodic collection jobs."""

from fastapi import APIRouter, Depends

from app.core.auth import require_admin
from app.scheduler import get_jobs_info, scheduler

router = APIRouter()


@router.get("/scheduler/jobs")
async def list_jobs():
    """List all scheduled jobs with their next run time."""
    return get_jobs_info()


@router.post("/scheduler/jobs/{job_id}/pause", dependencies=[Depends(require_admin)])
async def pause_job(job_id: str):
    """Pause a scheduled job. (Admin only)"""
    job = scheduler.get_job(job_id)
    if not job:
        return {"error": f"Job '{job_id}' not found"}
    job.pause()
    return {"status": "paused", "job_id": job_id}


@router.post("/scheduler/jobs/{job_id}/resume", dependencies=[Depends(require_admin)])
async def resume_job(job_id: str):
    """Resume a paused job. (Admin only)"""
    job = scheduler.get_job(job_id)
    if not job:
        return {"error": f"Job '{job_id}' not found"}
    job.resume()
    return {"status": "resumed", "job_id": job_id}


@router.post("/scheduler/run-all", dependencies=[Depends(require_admin)])
async def run_all_now():
    """Trigger all collector jobs immediately. (Admin only)"""
    from app.scheduler import _run_collector_job, DEFAULT_SCHEDULES

    triggered = []
    for source in DEFAULT_SCHEDULES:
        scheduler.add_job(
            _run_collector_job,
            args=[source],
            id=f"manual_{source}",
            replace_existing=True,
        )
        triggered.append(source)

    return {"status": "triggered", "collectors": triggered}
