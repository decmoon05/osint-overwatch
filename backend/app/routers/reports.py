"""Report API endpoints — generate and download security reports."""

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import require_admin
from app.database import get_db
from app.services.ai_report_service import generate_ai_prompt, generate_ai_report
from app.services.report_service import (
    generate_report_data,
    render_report_html,
    render_report_markdown,
)

router = APIRouter()


@router.get("/reports/weekly")
async def get_weekly_report(
    days: int = Query(default=7, ge=1, le=90),
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Get weekly report data as JSON."""
    return await generate_report_data(db, days, domain_id=domain_id)


@router.get("/reports/weekly/html", response_class=HTMLResponse)
async def download_weekly_html(
    days: int = Query(default=7, ge=1, le=90),
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Download weekly report as styled HTML."""
    data = await generate_report_data(db, days, domain_id=domain_id)
    return render_report_html(data)


@router.get("/reports/weekly/markdown")
async def download_weekly_markdown(
    days: int = Query(default=7, ge=1, le=90),
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Get weekly report as Markdown text."""
    data = await generate_report_data(db, days, domain_id=domain_id)
    return {"markdown": render_report_markdown(data)}


@router.post("/reports/generate", dependencies=[Depends(require_admin)])
async def generate_report(
    days: int = Query(default=7, ge=1, le=90),
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Manually trigger report generation and return data. (Admin only)"""
    data = await generate_report_data(db, days, domain_id=domain_id)
    return {
        "status": "generated",
        "period_days": days,
        "summary": data["summary"],
        "new_threats_count": len(data["new_threats"]),
        "top_assets_count": len(data["top_assets"]),
    }


@router.post("/reports/ai-generate", dependencies=[Depends(require_admin)])
async def ai_generate_report(
    days: int = Query(default=7, ge=1, le=90),
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Generate AI-powered security analysis report using Claude API. (Admin only)"""
    return await generate_ai_report(db, days, domain_id=domain_id)


@router.get("/reports/ai-prompt")
async def get_ai_prompt(
    days: int = Query(default=7, ge=1, le=90),
    domain_id: int | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Generate the AI analysis prompt for manual use (copy -> paste to Claude).

    Returns system prompt + user prompt + context summary.
    No API call - zero cost.
    """
    return await generate_ai_prompt(db, days, domain_id=domain_id)


@router.get("/reports/ai-status")
async def ai_report_status():
    """Check if AI report generation is available."""
    from app.config import settings

    has_key = bool(settings.anthropic_api_key)
    use_litellm = bool(settings.anthropic_base_url)

    # LiteLLM needs openai package, direct needs anthropic package
    try:
        if use_litellm:
            import openai  # noqa: F401
        else:
            import anthropic  # noqa: F401
        has_package = True
    except ImportError:
        has_package = False

    return {
        "available": has_key and has_package,
        "has_api_key": has_key,
        "has_package": has_package,
        "base_url": settings.anthropic_base_url or "https://api.anthropic.com",
        "model": settings.anthropic_model,
        "mode": "litellm" if use_litellm else "direct",
    }
