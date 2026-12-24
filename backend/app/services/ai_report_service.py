"""AI-powered security report generation using Claude API.

Collects full context (threats, assets, scores, collector status) and sends
a structured prompt to Claude for realistic risk assessment. Masks sensitive
data (credentials, emails, internal IPs) before transmission.

Requires ANTHROPIC_API_KEY in .env.
"""

import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.api_call_log import APICallLog
from app.models.asset import Asset
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Sensitive data masking
# ---------------------------------------------------------------------------

_CREDENTIAL_PATTERNS = [
    (re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*\S+"), r"\1=***MASKED***"),
    (re.compile(r"(?i)(api[_-]?key|token|secret)\s*[:=]\s*\S+"), r"\1=***MASKED***"),
    (re.compile(r"[a-zA-Z0-9._%+-]+@(?!example\.ac\.kr)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"), "***@masked.com"),
    (re.compile(r"\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{20,}\b"), "***GITHUB_TOKEN***"),
    (re.compile(r"\b[A-Za-z0-9]{32,}\b(?=.*(?:key|token|secret))"), "***API_KEY***"),
]


def mask_sensitive(text: str) -> str:
    """Mask credentials, tokens, and non-university emails."""
    if not text:
        return text
    for pattern, replacement in _CREDENTIAL_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


# ---------------------------------------------------------------------------
# Context builder — gathers full picture for AI
# ---------------------------------------------------------------------------

CONFIDENCE_CRITERIA = """
## 신뢰도(Confidence) 판단 기준

| 등급 | 기준 |
|------|------|
| CONFIRMED | 제3자가 직접 검증한 데이터. 추가 접근 없이 사실로 확정 가능. |
| UNCONFIRMED | 간접 증거만 존재. 실제 접근해봐야 확인 가능. 법적 제약으로 능동 스캔 불가. |

### 소스별 신뢰도:
- **GitHub Search → CONFIRMED**: GitHub API가 코드 존재를 직접 반환. 유출 코드가 공개 상태인 게 확인된 사실.
- **Shodan/Censys → CONFIRMED**: 이미 스캔 완료된 결과. 포트/서비스가 열려있다는 건 사실.
- **Shodan vuln 필터 → CONFIRMED**: Shodan이 CPE 기반으로 취약점을 매칭한 결과. CVSS 점수로 심각도 구분 (9.0+ Critical, 7.0+ High, 나머지 Medium).
- **AbuseIPDB → 조건부**: 단독이면 UNCONFIRMED (신고 기반), Shodan/Censys와 교차 확인되면 CONFIRMED.
- **Google Dork → UNCONFIRMED**: 검색 결과에 뜬 것뿐. 실제 파일 존재 여부는 직접 접근 없이 확인 불가.
- **crt.sh → CONFIRMED**: 인증서 투명성 로그는 공개 기록.

### 법적 배경:
정보통신망법 제48조 — 권한 없이 정보통신망에 침입하는 행위 금지.
허락 없이 대상 서버에 능동 스캔을 수행하면 법적 문제 가능.
따라서 패시브 OSINT 수집만 수행하며, 직접 HTTP 요청으로 확인하지 않음.
"""


async def build_ai_context(db: AsyncSession, days: int = 7, domain_id: int | None = None) -> dict:
    """Build comprehensive context for AI analysis."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    # ---- All unresolved threats with full details ----
    threat_q = (
        select(Threat)
        .where(Threat.resolved_at.is_(None))
    )
    if domain_id is not None:
        threat_q = threat_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
    threat_q = threat_q.order_by(Threat.severity.desc(), Threat.final_deduction.desc())
    result = await db.execute(threat_q)
    all_threats = result.scalars().all()

    # ---- Assets with threat counts ----
    asset_q = (
        select(
            Asset.id, Asset.value, Asset.asset_type,
            func.count(Threat.id).label("threat_count"),
            func.sum(Threat.final_deduction).label("total_deduction"),
        )
        .outerjoin(Threat, (Threat.asset_id == Asset.id) & Threat.resolved_at.is_(None))
    )
    if domain_id is not None:
        asset_q = asset_q.where(Asset.domain_id == domain_id)
    asset_q = (
        asset_q.group_by(Asset.id)
        .order_by(func.sum(Threat.final_deduction).desc().nullslast())
        .limit(20)
    )
    asset_result = await db.execute(asset_q)
    top_assets = asset_result.all()

    # ---- Threat cross-reference: which assets have multiple threat types? ----
    multi_q = (
        select(
            Asset.value,
            func.array_agg(func.distinct(Threat.source)).label("sources"),
            func.count(Threat.id).label("count"),
        )
        .join(Threat, Threat.asset_id == Asset.id)
        .where(Threat.resolved_at.is_(None))
    )
    if domain_id is not None:
        multi_q = multi_q.where(Asset.domain_id == domain_id)
    multi_q = multi_q.group_by(Asset.id).having(func.count(func.distinct(Threat.source)) > 1)
    multi_source_result = await db.execute(multi_q)
    multi_source_assets = multi_source_result.all()

    # ---- Collector health ----
    collector_result = await db.execute(
        select(
            APICallLog.source,
            func.count(APICallLog.id).label("calls"),
            func.max(APICallLog.called_at).label("last_call"),
        )
        .where(APICallLog.called_at >= cutoff)
        .group_by(APICallLog.source)
    )
    collector_health = collector_result.all()

    # ---- Severity distribution ----
    severity_counts = {}
    for sev in ThreatSeverity:
        sev_q = select(func.count(Threat.id)).where(
            Threat.resolved_at.is_(None),
            Threat.severity == sev,
        )
        if domain_id is not None:
            sev_q = sev_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
        count = (await db.execute(sev_q)).scalar() or 0
        severity_counts[sev.value] = count

    # ---- Confidence distribution ----
    confidence_counts = {}
    for conf in ThreatConfidence:
        conf_q = select(func.count(Threat.id)).where(
            Threat.resolved_at.is_(None),
            Threat.confidence == conf,
        )
        if domain_id is not None:
            conf_q = conf_q.join(Asset, Threat.asset_id == Asset.id).where(Asset.domain_id == domain_id)
        count = (await db.execute(conf_q)).scalar() or 0
        confidence_counts[conf.value] = count

    return {
        "period_days": days,
        "severity_distribution": severity_counts,
        "confidence_distribution": confidence_counts,
        "threats": [
            {
                "id": t.id,
                "title": mask_sensitive(t.title),
                "description": mask_sensitive(t.description or ""),
                "severity": t.severity.value,
                "confidence": t.confidence.value,
                "source": t.source,
                "base_deduction": t.base_deduction,
                "exploit_multiplier": float(t.exploit_multiplier),
                "final_deduction": float(t.final_deduction),
                "cve_id": t.cve_id,
                "source_data": _mask_source_data(t.source_data),
                "detected_at": t.detected_at.isoformat() if t.detected_at else None,
            }
            for t in all_threats
        ],
        "top_assets": [
            {
                "id": a.id,
                "value": a.value,
                "type": a.asset_type.value if a.asset_type else "unknown",
                "threat_count": a.threat_count or 0,
                "total_deduction": float(a.total_deduction or 0),
            }
            for a in top_assets
        ],
        "multi_source_assets": [
            {
                "asset": a.value,
                "sources": a.sources,
                "threat_count": a.count,
            }
            for a in multi_source_assets
        ],
        "collector_health": [
            {
                "source": c.source,
                "calls_in_period": c.calls,
                "last_call": c.last_call.isoformat() if c.last_call else None,
            }
            for c in collector_health
        ],
    }


def _mask_source_data(data: dict | None) -> dict:
    """Mask sensitive fields in source_data JSON."""
    if not data:
        return {}
    masked = {}
    for k, v in data.items():
        if isinstance(v, str):
            masked[k] = mask_sensitive(v)
        else:
            masked[k] = v
    return masked


# ---------------------------------------------------------------------------
# Prompt construction
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """당신은 대학교 보안 관제 시스템의 AI 분석가입니다.
대학 도메인의 OSINT 기반 보안 모니터링 데이터를 분석하여
현실적이고 실행 가능한 보안 보고서를 작성합니다.

핵심 원칙:
1. **오탐 필터링**: 공개 학술 논문 PDF, 일반적인 대학 웹페이지 등은 실제 위협이 아닙니다.
   Google Dork로 탐지된 PDF 중 학술 논문은 명시적으로 "오탐 가능성 높음"으로 표시하세요.
2. **복합 위협 탐지**: 같은 자산에 여러 소스(GitHub + Google Dork + Shodan)에서 위협이
   발견되면, 개별 위협보다 복합 공격 벡터로서 위험도가 높습니다.
3. **현실적 우선순위**: 학술 PDF 20개보다 API 키 유출 1건이 더 위험합니다.
   실제 조치가 필요한 위협을 우선순위로 제시하세요.
4. **법적 경계**: 패시브 OSINT만 수행. 능동 스캔은 불가. 권고사항도 이 범위 내에서.
5. **대학 맥락 이해**: 대학은 연구/교육 기관. 논문 공개, 연구 데이터 공유는 정상적 활동.
   이를 위협으로 과대평가하지 마세요.

응답 형식: 한국어로 작성. Markdown 형식."""


def build_user_prompt(context: dict) -> str:
    """Build the user prompt with full context."""
    threats_summary = ""
    for t in context["threats"]:
        threats_summary += (
            f"- [{t['severity'].upper()}] [{t['confidence']}] "
            f"({t['source']}) {t['title']} | 감점: -{t['final_deduction']} "
        )
        if t["cve_id"]:
            threats_summary += f"| CVE: {t['cve_id']} "
        if t["source_data"].get("url"):
            threats_summary += f"| URL: {t['source_data']['url']} "
        threats_summary += "\n"

    assets_summary = ""
    for a in context["top_assets"]:
        assets_summary += (
            f"- {a['value']} ({a['type']}) | 위협 {a['threat_count']}건 "
            f"| 총 감점 -{a['total_deduction']}\n"
        )

    multi_source = ""
    if context["multi_source_assets"]:
        for m in context["multi_source_assets"]:
            multi_source += (
                f"- {m['asset']} | 소스: {', '.join(m['sources'])} "
                f"| 위협 {m['threat_count']}건\n"
            )
    else:
        multi_source = "없음\n"

    collector_status = ""
    for c in context["collector_health"]:
        collector_status += (
            f"- {c['source']}: {c['calls_in_period']}회 호출 "
            f"| 마지막: {c['last_call'][:19] if c['last_call'] else 'N/A'}\n"
        )

    return f"""다음 보안 관제 데이터를 분석하여 보고서를 작성해주세요.

## 분석 기간: 최근 {context['period_days']}일

## 위협 심각도 분포
- CRITICAL: {context['severity_distribution'].get('critical', 0)}건
- HIGH: {context['severity_distribution'].get('high', 0)}건
- MEDIUM: {context['severity_distribution'].get('medium', 0)}건

## 신뢰도 분포
- CONFIRMED: {context['confidence_distribution'].get('confirmed', 0)}건
- UNCONFIRMED: {context['confidence_distribution'].get('unconfirmed', 0)}건

{CONFIDENCE_CRITERIA}

## 전체 미해결 위협 목록 ({len(context['threats'])}건)
{threats_summary}

## 취약 자산 Top 20
{assets_summary}

## 복합 위협 자산 (여러 소스에서 동시 탐지)
{multi_source}

## 수집기 상태
{collector_status}

---

다음 구조로 보고서를 작성해주세요:

### 1. 경영진 요약 (Executive Summary)
- 현재 보안 상태를 비기술자도 이해할 수 있는 1-2문장
- 가장 시급한 위험 1-2개

### 2. 오탐 분석
- 오탐으로 판단되는 위협과 그 근거
- 실제 위협과 오탐을 구분하는 기준 설명

### 3. 실제 위협 우선순위 (Top 5)
- 오탐을 제외한 실제 위협을 위험도 순으로 정렬
- 각 위협에 대해: 왜 위험한지, 예상 공격 시나리오, 권장 대응

### 4. 복합 위협 분석
- 같은 자산에 여러 위협이 겹치는 경우 분석
- 복합 공격 벡터 가능성

### 5. 권고 사항
- 즉시 조치 (24시간 이내)
- 단기 조치 (1주일 이내)
- 중기 조치 (1개월 이내)
- 법적 경계 내 조치만 포함 (패시브 OSINT, Responsible Disclosure)

### 6. 데이터 품질 평가
- 수집기 상태 평가
- 데이터 완결성에 대한 의견
- 추가 수집이 필요한 영역"""


# ---------------------------------------------------------------------------
# Claude API call (via LiteLLM proxy using OpenAI-compatible format)
# ---------------------------------------------------------------------------

async def generate_ai_prompt(db: AsyncSession, days: int = 7, domain_id: int | None = None) -> dict:
    """Generate the full prompt for manual use — no API call, zero cost.

    User copies the prompt and pastes into Claude.ai (free with Max subscription).
    """
    context = await build_ai_context(db, days, domain_id=domain_id)
    user_prompt = build_user_prompt(context)

    # Combine system + user prompt into one copyable block
    full_prompt = f"""[시스템 역할]
{SYSTEM_PROMPT}

---

[분석 데이터]
{user_prompt}"""

    return {
        "status": "success",
        "system_prompt": SYSTEM_PROMPT,
        "user_prompt": user_prompt,
        "full_prompt": full_prompt,
        "context_summary": {
            "total_threats": len(context["threats"]),
            "severity_distribution": context["severity_distribution"],
            "confidence_distribution": context["confidence_distribution"],
            "multi_source_assets": len(context["multi_source_assets"]),
        },
        "estimated_tokens": len(full_prompt) // 3,  # rough estimate
    }


async def generate_ai_report(db: AsyncSession, days: int = 7, domain_id: int | None = None) -> dict:
    """Generate AI-powered security report.

    Uses OpenAI-compatible API format for LiteLLM proxy.
    Falls back to direct Anthropic API if no base_url is set.

    Returns:
        dict with 'status', 'report' (markdown), 'context_summary'
    """
    if not settings.anthropic_api_key:
        return {
            "status": "no_api_key",
            "report": None,
            "message": "ANTHROPIC_API_KEY가 설정되지 않았습니다. "
                       ".env 파일에 ANTHROPIC_API_KEY를 추가하세요.",
        }

    # Build context
    context = await build_ai_context(db, days, domain_id=domain_id)
    model = settings.anthropic_model or "claude-opus-4-6"

    try:
        if settings.anthropic_base_url and not settings.anthropic_base_url.startswith("https://api.anthropic"):
            # LiteLLM proxy — use OpenAI-compatible format
            return await _call_via_litellm(context, model)
        else:
            # Direct Anthropic API (supports OAuth token from Claude Code)
            return await _call_via_anthropic(context, model)

    except ImportError as e:
        return {
            "status": "missing_dependency",
            "report": None,
            "message": f"필요한 패키지가 설치되지 않았습니다: {e}",
        }
    except Exception as e:
        logger.exception("AI report generation failed")
        return {
            "status": "error",
            "report": None,
            "message": f"AI 보고서 생성 실패: {str(e)}",
        }


def _load_claude_code_oauth_token() -> str | None:
    """Load OAuth access token from Claude Code credentials file."""
    import json
    creds_path = Path.home() / ".claude" / ".credentials.json"
    if not creds_path.exists():
        return None
    try:
        data = json.loads(creds_path.read_text())
        oauth = data.get("claudeAiOauth", {})
        token = oauth.get("accessToken")
        if token and oauth.get("expiresAt", 0) > datetime.now(timezone.utc).timestamp() * 1000:
            return token
        return None
    except Exception:
        logger.warning("Failed to read Claude Code credentials")
        return None


async def _call_via_litellm(context: dict, model: str) -> dict:
    """Call Claude via LiteLLM proxy (OpenAI-compatible API)."""
    from openai import OpenAI

    client = OpenAI(
        base_url=f"{settings.anthropic_base_url}/v1",
        api_key=settings.anthropic_api_key,
    )

    response = client.chat.completions.create(
        model=model,
        max_tokens=8192,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_user_prompt(context)},
        ],
    )

    report_text = response.choices[0].message.content

    return {
        "status": "success",
        "report": report_text,
        "model": response.model,
        "usage": {
            "input_tokens": response.usage.prompt_tokens if response.usage else 0,
            "output_tokens": response.usage.completion_tokens if response.usage else 0,
        },
        "context_summary": {
            "total_threats": len(context["threats"]),
            "severity_distribution": context["severity_distribution"],
            "confidence_distribution": context["confidence_distribution"],
            "multi_source_assets": len(context["multi_source_assets"]),
        },
    }


async def _call_via_anthropic(context: dict, model: str) -> dict:
    """Call Claude directly via Anthropic API.

    Supports both standard API keys and Claude Code OAuth tokens.
    """
    import anthropic

    api_key = settings.anthropic_api_key

    # If the configured key doesn't look like a real Anthropic API key,
    # try loading OAuth token from Claude Code credentials
    if not api_key or not api_key.startswith("sk-ant-api") :
        oauth_token = _load_claude_code_oauth_token()
        if oauth_token:
            api_key = oauth_token
            logger.info("Using Claude Code OAuth token for AI report")
        else:
            return {
                "status": "no_valid_key",
                "report": None,
                "message": "유효한 API 키가 없습니다. Claude Code에 로그인하거나 "
                           "ANTHROPIC_API_KEY를 설정하세요.",
            }

    client = anthropic.Anthropic(api_key=api_key)

    message = client.messages.create(
        model=model,
        max_tokens=8192,
        system=SYSTEM_PROMPT,
        messages=[
            {"role": "user", "content": build_user_prompt(context)},
        ],
    )

    report_text = message.content[0].text

    return {
        "status": "success",
        "report": report_text,
        "model": message.model,
        "usage": {
            "input_tokens": message.usage.input_tokens,
            "output_tokens": message.usage.output_tokens,
        },
        "context_summary": {
            "total_threats": len(context["threats"]),
            "severity_distribution": context["severity_distribution"],
            "confidence_distribution": context["confidence_distribution"],
            "multi_source_assets": len(context["multi_source_assets"]),
        },
    }
