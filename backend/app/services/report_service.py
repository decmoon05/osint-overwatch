"""Weekly security report generation service.

Generates Markdown and HTML reports containing:
- Overall security score and grade
- New threats discovered during the period
- Collector execution summaries
- Top vulnerable assets
- Recommended actions
"""

import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

from jinja2 import Template
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_call_log import APICallLog
from app.models.asset import Asset
from app.models.threat import Threat, ThreatSeverity
from app.services.dashboard_service import (
    get_dashboard_summary,
    get_top_vulnerable_assets,
)

logger = logging.getLogger(__name__)

# Grade-based recommendations
RECOMMENDATIONS = {
    "CRITICAL": [
        "즉시 학교 보안팀에 제보하십시오 (Responsible Disclosure)",
        "CRITICAL 위협의 자산을 격리하거나 접근 차단을 검토하십시오",
        "API 키/자격증명 유출이 있다면 즉시 교체하십시오",
    ],
    "HIGH": [
        "48시간 내 학교 보안팀에 보고하십시오",
        "노출된 포트와 서비스를 검토하고 불필요한 것은 차단을 요청하십시오",
        "관리자 페이지 노출 여부를 확인하십시오",
    ],
    "MEDIUM": [
        "주간 리포트에 포함하여 추적하십시오",
        "인증서 만료 임박 자산을 확인하십시오",
        "오래된 위협 데이터의 재검증을 고려하십시오",
    ],
    "LOW": [
        "현재 상태를 유지하고 모니터링을 계속하십시오",
        "정기 수집 스케줄이 정상 작동 중인지 확인하십시오",
    ],
}


async def generate_report_data(
    db: AsyncSession, days: int = 7, domain_id: int | None = None
) -> dict:
    """Gather all data needed for a weekly report."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    now = datetime.now(timezone.utc)

    # Overall summary
    summary = await get_dashboard_summary(db, domain_id=domain_id)

    # Top vulnerable assets
    top_assets = await get_top_vulnerable_assets(db, limit=10, domain_id=domain_id)

    # New threats in period (미해결만)
    new_threats_q = (
        select(Threat)
        .where(Threat.detected_at >= cutoff, Threat.resolved_at.is_(None))
    )
    if domain_id is not None:
        new_threats_q = new_threats_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    new_threats_q = new_threats_q.order_by(Threat.detected_at.desc())
    result = await db.execute(new_threats_q)
    new_threats = result.scalars().all()

    # Threat counts by severity for the period (미해결만)
    period_severity = {}
    for sev in ThreatSeverity:
        sev_q = select(func.count(Threat.id)).where(
            Threat.detected_at >= cutoff,
            Threat.resolved_at.is_(None),
            Threat.severity == sev,
        )
        if domain_id is not None:
            sev_q = sev_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
        count = (await db.execute(sev_q)).scalar() or 0
        period_severity[sev.value] = count

    # Collector activity in period
    collector_stats = []
    sources_result = await db.execute(
        select(
            APICallLog.source,
            func.count(APICallLog.id).label("calls"),
            func.sum(
                case((APICallLog.response_status >= 400, 1), else_=0)
            ).label("errors"),
        )
        .where(APICallLog.called_at >= cutoff)
        .group_by(APICallLog.source)
    )
    for source, calls, errors in sources_result.all():
        collector_stats.append({
            "source": source,
            "calls": calls,
            "errors": int(errors or 0),
        })

    # Grade-based recommendations
    grade = summary.get("grade", "LOW")
    recommendations = RECOMMENDATIONS.get(grade, RECOMMENDATIONS["LOW"])

    return {
        "generated_at": now.isoformat(),
        "period_start": cutoff.isoformat(),
        "period_end": now.isoformat(),
        "period_days": days,
        "summary": summary,
        "top_assets": top_assets,
        "new_threats": [
            {
                "id": t.id,
                "title": t.title,
                "severity": t.severity.value,
                "source": t.source,
                "confidence": t.confidence.value,
                "detected_at": t.detected_at.isoformat() if t.detected_at else None,
            }
            for t in new_threats[:50]  # Cap at 50
        ],
        "period_severity": period_severity,
        "collector_stats": collector_stats,
        "recommendations": recommendations,
    }


def render_report_markdown(data: dict) -> str:
    """Render report data as Markdown."""
    summary = data["summary"]
    grade = summary.get("grade", "N/A")
    score = summary.get("overall_score", 0)

    lines = [
        f"# OSINT Overwatch 주간 보안 리포트",
        f"",
        f"**기간:** {data['period_start'][:10]} ~ {data['period_end'][:10]} ({data['period_days']}일)",
        f"**생성:** {data['generated_at'][:19]}",
        f"",
        f"## 1. 전체 보안 상태",
        f"",
        f"| 항목 | 값 |",
        f"|------|-----|",
        f"| 보안 점수 | **{score}/100** |",
        f"| 등급 | **{grade}** |",
        f"| 전체 자산 | {summary.get('total_assets', 0)} |",
        f"| 미해결 위협 | {summary.get('unresolved_threats', 0)} |",
        f"| 24h 신규 도메인 | {summary.get('new_subdomains_24h', 0)} |",
        f"",
        f"## 2. 기간 내 신규 위협 ({len(data['new_threats'])}건)",
        f"",
    ]

    period_sev = data["period_severity"]
    lines.append(f"- CRITICAL: {period_sev.get('critical', 0)}건")
    lines.append(f"- HIGH: {period_sev.get('high', 0)}건")
    lines.append(f"- MEDIUM: {period_sev.get('medium', 0)}건")
    lines.append("")

    if data["new_threats"]:
        lines.append("| 위협 | 심각도 | 출처 | 신뢰도 | 탐지일 |")
        lines.append("|------|--------|------|--------|--------|")
        for t in data["new_threats"][:20]:
            lines.append(
                f"| {t['title'][:40]} | {t['severity'].upper()} | "
                f"{t['source']} | {t['confidence']} | {t['detected_at'][:10] if t['detected_at'] else 'N/A'} |"
            )
        if len(data["new_threats"]) > 20:
            lines.append(f"| ... 외 {len(data['new_threats']) - 20}건 | | | | |")
    lines.append("")

    lines.append("## 3. 취약 자산 Top 10")
    lines.append("")
    if data["top_assets"]:
        lines.append("| 순위 | 자산 | 유형 | 위협 수 | 점수 |")
        lines.append("|------|------|------|---------|------|")
        for a in data["top_assets"]:
            lines.append(
                f"| {a['rank']} | {a['asset'][:30]} | {a['type']} | "
                f"{a['threats']} | {a['score']} |"
            )
    lines.append("")

    lines.append("## 4. 수집기 활동")
    lines.append("")
    if data["collector_stats"]:
        lines.append("| 수집기 | API 호출 | 에러 |")
        lines.append("|--------|----------|------|")
        for c in data["collector_stats"]:
            lines.append(f"| {c['source']} | {c['calls']} | {c['errors']} |")
    lines.append("")

    lines.append("## 5. 권고 사항")
    lines.append("")
    for i, rec in enumerate(data["recommendations"], 1):
        lines.append(f"{i}. {rec}")
    lines.append("")

    lines.append("---")
    lines.append("*이 리포트는 OSINT Overwatch 자동 생성 시스템에 의해 작성되었습니다.*")

    return "\n".join(lines)


REPORT_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<title>OSINT Overwatch 주간 보안 리포트</title>
<style>
body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; max-width: 900px; margin: 0 auto; padding: 20px; }
h1, h2 { color: #f8fafc; }
h1 { border-bottom: 2px solid #3b82f6; padding-bottom: 10px; }
table { width: 100%; border-collapse: collapse; margin: 15px 0; }
th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #334155; }
th { background: #1e293b; color: #94a3b8; font-weight: 600; }
.score { font-size: 2em; font-weight: bold; }
.critical { color: #ef4444; }
.high { color: #f97316; }
.medium { color: #eab308; }
.low { color: #22c55e; }
.meta { color: #64748b; font-size: 0.9em; }
.card { background: #1e293b; border-radius: 8px; padding: 15px; margin: 10px 0; }
.rec { background: #1e293b; border-left: 3px solid #3b82f6; padding: 10px 15px; margin: 5px 0; }
footer { text-align: center; color: #475569; margin-top: 30px; padding-top: 10px; border-top: 1px solid #334155; }
</style>
</head>
<body>
<h1>OSINT Overwatch 주간 보안 리포트</h1>
<p class="meta">기간: {{ period_start[:10] }} ~ {{ period_end[:10] }} ({{ period_days }}일) | 생성: {{ generated_at[:19] }}</p>

<h2>1. 전체 보안 상태</h2>
<div class="card">
  <span class="score {{ summary.grade | lower }}">{{ summary.overall_score }}/100</span>
  <span class="{{ summary.grade | lower }}" style="font-size:1.5em;margin-left:15px">{{ summary.grade }}</span>
</div>
<table>
<tr><th>전체 자산</th><th>미해결 위협</th><th>24h 신규 도메인</th></tr>
<tr><td>{{ summary.total_assets }}</td><td>{{ summary.unresolved_threats }}</td><td>{{ summary.new_subdomains_24h }}</td></tr>
</table>

<h2>2. 기간 내 신규 위협 ({{ new_threats | length }}건)</h2>
<p>CRITICAL: <span class="critical">{{ period_severity.get('critical', 0) }}</span> | HIGH: <span class="high">{{ period_severity.get('high', 0) }}</span> | MEDIUM: <span class="medium">{{ period_severity.get('medium', 0) }}</span></p>
{% if new_threats %}
<table>
<tr><th>위협</th><th>심각도</th><th>출처</th><th>신뢰도</th><th>탐지일</th></tr>
{% for t in new_threats[:20] %}
<tr><td>{{ t.title[:40] }}</td><td class="{{ t.severity }}">{{ t.severity | upper }}</td><td>{{ t.source }}</td><td>{{ t.confidence }}</td><td>{{ t.detected_at[:10] if t.detected_at else 'N/A' }}</td></tr>
{% endfor %}
</table>
{% endif %}

<h2>3. 취약 자산 Top 10</h2>
{% if top_assets %}
<table>
<tr><th>#</th><th>자산</th><th>유형</th><th>위협 수</th><th>점수</th></tr>
{% for a in top_assets %}
<tr><td>{{ a.rank }}</td><td>{{ a.asset[:30] }}</td><td>{{ a.type }}</td><td>{{ a.threats }}</td><td>{{ a.score }}</td></tr>
{% endfor %}
</table>
{% endif %}

<h2>4. 수집기 활동</h2>
{% if collector_stats %}
<table>
<tr><th>수집기</th><th>API 호출</th><th>에러</th></tr>
{% for c in collector_stats %}
<tr><td>{{ c.source }}</td><td>{{ c.calls }}</td><td>{{ c.errors }}</td></tr>
{% endfor %}
</table>
{% endif %}

<h2>5. 권고 사항</h2>
{% for rec in recommendations %}
<div class="rec">{{ loop.index }}. {{ rec }}</div>
{% endfor %}

<footer>OSINT Overwatch 자동 생성 리포트</footer>
</body>
</html>"""


def render_report_html(data: dict) -> str:
    """Render report data as styled HTML."""
    template = Template(REPORT_HTML_TEMPLATE)
    return template.render(**data)
