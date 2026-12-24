"""교차 소스 검증 + 가중 스코어링 + 오탐 자동 격리 서비스.

논문 기반 오탐 감소 파이프라인:

[1] Explainable OSINT Pipeline (Sharma, 2026):
    - 가산 모델: S = B + W_src + C_cross + C_evidence - P_penalty
    - score_breakdown: 각 위협에 점수 산출 근거 기록 (감사 가능)
    - Silver-label: ground truth proxy로 TP/FP 자동 분류
    - 3-tier: High(>=70) / Medium(40~69) / Low(<40, 자동 격리)

[2] PMC "Automated Assessment of OSINT Sources":
    - 소스 신뢰도를 시간 감쇠(decay) 기반으로 동적 평가
    - 커뮤니티 합의(교차 소스) 기반 검증

[3] MDPI "Automated OSINT Techniques" (2025):
    - 자산 그룹핑 후 이상치 패턴 탐지
    - 보안팀 수동 트리아지 시간 58% 감소
"""

import logging
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════
# Layer 1: 소스 신뢰도 가중치 (W_src)
# PMC 논문: 소스 유형별 기본 신뢰도
# ═══════════════════════════════════════════

SOURCE_WEIGHTS: dict[str, int] = {
    "shodan": 20,         # 기술 배너 직접 수집
    "censys": 18,         # 호스트 인텔리전스
    "crtsh": 15,          # 인증서 투명성 로그 (사실 데이터)
    "whois_krnic": 15,    # 등록 기관 공식 데이터
    "abuseipdb": 12,      # 커뮤니티 신고 기반
    "github_search": 10,  # 코드 존재 확인, 맥락 필요
    "google_dork": 5,     # 검색 결과만, 접근 미확인
}

# ═══════════════════════════════════════════
# Layer 2: 교차 소스 보너스 (C_cross)
# Explainable Pipeline: 다중 소스 확인 시 가산
# ═══════════════════════════════════════════

CROSS_SOURCE_BONUS = {
    0: 0,    # 단독 소스
    1: 10,   # 1개 추가 소스
    2: 18,   # 2개 추가 소스
    3: 25,   # 3개+ 추가 소스
}

# ═══════════════════════════════════════════
# Layer 3: 증거 품질 보너스 (C_evidence)
# ═══════════════════════════════════════════

EVIDENCE_CVE_ID = 8        # CVE ID 존재
EVIDENCE_NVD_ENRICHED = 6  # NVD 설명 보강 완료
EVIDENCE_CVSS_SCORE = 6    # CVSS 점수 확인됨
EVIDENCE_SENSITIVE = 5     # 민감 패턴 매칭 (크레덴셜 등)

# ═══════════════════════════════════════════
# 페널티 (P_penalty)
# Explainable Pipeline: 신호 부재 시 감점
# ═══════════════════════════════════════════

PENALTY_NO_DESCRIPTION = 5   # 설명 없음
PENALTY_PLACEHOLDER = 10     # 플레이스홀더 값 (change-me 등)
PENALTY_EXAMPLE_FILE = 8     # .env.example 등 예시 파일
PENALTY_SINGLE_LOW_SRC = 5   # 신뢰도 낮은 단독 소스

# ═══════════════════════════════════════════
# Silver-label: 오탐 자동 식별 기준
# Explainable Pipeline: ground truth proxy
# ═══════════════════════════════════════════

# True Positive proxy: 이 조건 만족 시 거의 확실한 위협
TP_RULES = [
    lambda t, sd: t.cve_id is not None and sd.get("cvss", 0) and sd["cvss"] >= 9.0,
    lambda t, sd: t.source == "shodan" and sd.get("port") in (3306, 5432, 6379, 27017, 23),
    lambda t, sd: sd.get("has_sensitive_pattern") is True and ".example" not in (sd.get("file_path", "") or ""),
]

# False Positive proxy: 이 조건 만족 시 거의 확실한 오탐
FP_RULES = [
    # .env.example + 플레이스홀더 → 오탐
    lambda t, sd: any(x in (sd.get("file_path", "") or sd.get("file", "") or "").lower()
                      for x in [".example", ".sample", ".template"])
                  and any(x in (t.description or "").lower()
                          for x in ["change-me", "placeholder", "your-key"]),
    # 대규모 데이터셋 레포 (도메인 목록에 포함된 것)
    lambda t, sd: t.source == "github_search"
                  and any(x in (sd.get("repo", "") or "").lower()
                          for x in ["ror-community", "misp/", "rinvex/", "porn-domains",
                                    "pkgsrc", "all-cabal", "rfc-translater"]),
    # Google Dork 정상 로그인 페이지
    lambda t, sd: t.source == "google_dork"
                  and any(x in (sd.get("url", "") or "").lower()
                          for x in ["/login.do", "/login.php", "/login.jsp", "/member/login"]),
    # Google Dork 학술 검색 결과
    lambda t, sd: t.source == "google_dork"
                  and any(x in (sd.get("url", "") or "").lower()
                          for x in ["/search/arz/result", "/search/detail/"]),
]

# ═══════════════════════════════════════════
# 3-tier 분류 임계값
# Explainable Pipeline: High/Medium/Low
# ═══════════════════════════════════════════

TIER_HIGH = 70     # 분석가 리뷰, 차단 고려
TIER_MEDIUM = 40   # 모니터링
# < 40 = Low (자동 격리, 대시보드에서 흐리게 표시)

BASE_SCORE = 10    # 기본 점수 (모든 위협에 부여)
MAX_SCORE = 100


def _calculate_score_with_breakdown(
    threat: Threat,
    asset_threats: list[Threat],
) -> tuple[int, dict]:
    """Explainable Pipeline 방식: 가산 모델 + score_breakdown.

    S = B + W_src + C_cross + C_evidence - P_penalty
    clamp(0, 100)

    Returns: (score, breakdown_dict)
    """
    sd = threat.source_data or {}
    desc = threat.description or ""
    breakdown = {}

    # Base
    score = BASE_SCORE
    breakdown["base"] = BASE_SCORE

    # W_src: 소스 가중치
    w_src = SOURCE_WEIGHTS.get(threat.source, 8)
    score += w_src
    breakdown["source_weight"] = {"source": threat.source, "points": w_src}

    # C_cross: 교차 소스 보너스
    other_sources = set()
    for t in asset_threats:
        if t.id != threat.id and t.source != threat.source:
            other_sources.add(t.source)
    cross_count = min(len(other_sources), 3)
    c_cross = CROSS_SOURCE_BONUS.get(cross_count, 25)
    score += c_cross
    breakdown["cross_source"] = {
        "other_sources": sorted(other_sources),
        "count": len(other_sources),
        "points": c_cross,
    }

    # C_evidence: 증거 품질
    c_evidence = 0
    evidence_details = []
    if threat.cve_id:
        c_evidence += EVIDENCE_CVE_ID
        evidence_details.append(f"CVE ID: +{EVIDENCE_CVE_ID}")
    if "■ CVE:" in desc:
        c_evidence += EVIDENCE_NVD_ENRICHED
        evidence_details.append(f"NVD enriched: +{EVIDENCE_NVD_ENRICHED}")
    if sd.get("cvss"):
        c_evidence += EVIDENCE_CVSS_SCORE
        evidence_details.append(f"CVSS score: +{EVIDENCE_CVSS_SCORE}")
    if sd.get("has_sensitive_pattern"):
        c_evidence += EVIDENCE_SENSITIVE
        evidence_details.append(f"Sensitive pattern: +{EVIDENCE_SENSITIVE}")
    score += c_evidence
    breakdown["evidence"] = {"details": evidence_details, "points": c_evidence}

    # P_penalty: 감점
    penalty = 0
    penalty_details = []
    if not desc or len(desc) < 20:
        penalty += PENALTY_NO_DESCRIPTION
        penalty_details.append(f"No description: -{PENALTY_NO_DESCRIPTION}")
    fp = sd.get("file_path", sd.get("file", "") or "")
    if any(x in fp.lower() for x in [".example", ".sample", ".template"]):
        penalty += PENALTY_EXAMPLE_FILE
        penalty_details.append(f"Example file: -{PENALTY_EXAMPLE_FILE}")
    if any(x in desc.lower() for x in ["change-me", "placeholder", "your-key-here"]):
        penalty += PENALTY_PLACEHOLDER
        penalty_details.append(f"Placeholder value: -{PENALTY_PLACEHOLDER}")
    if len(other_sources) == 0 and w_src <= 10:
        penalty += PENALTY_SINGLE_LOW_SRC
        penalty_details.append(f"Single low-reliability source: -{PENALTY_SINGLE_LOW_SRC}")
    score -= penalty
    breakdown["penalty"] = {"details": penalty_details, "points": -penalty}

    # Silver-label 보너스/감점
    silver_label = None
    for rule in TP_RULES:
        try:
            if rule(threat, sd):
                score += 15
                silver_label = "TP_proxy"
                breakdown["silver_label"] = {"label": "TP_proxy", "points": 15}
                break
        except Exception:
            pass
    if not silver_label:
        for rule in FP_RULES:
            try:
                if rule(threat, sd):
                    score -= 20
                    silver_label = "FP_proxy"
                    breakdown["silver_label"] = {"label": "FP_proxy", "points": -20}
                    break
            except Exception:
                pass

    # Clamp
    final_score = max(0, min(MAX_SCORE, score))
    breakdown["raw_score"] = score
    breakdown["final_score"] = final_score

    # Tier
    if final_score >= TIER_HIGH:
        breakdown["tier"] = "HIGH"
    elif final_score >= TIER_MEDIUM:
        breakdown["tier"] = "MEDIUM"
    else:
        breakdown["tier"] = "LOW"

    return final_score, breakdown


async def validate_threats(
    db: AsyncSession,
    domain_id: int | None = None,
) -> dict:
    """논문 기반 교차 소스 검증 + 3-tier 분류 + 오탐 자동 격리.

    Returns: {
        "validated": int,
        "upgraded": int,      # UNCONFIRMED → CONFIRMED
        "downgraded": int,    # 심각도 다운
        "auto_resolved": int, # FP_proxy로 자동 격리
        "tier_high": int,
        "tier_medium": int,
        "tier_low": int,
    }
    """
    query = select(Threat).where(Threat.resolved_at.is_(None))
    if domain_id is not None:
        query = query.join(Asset, Threat.asset_id == Asset.id).where(
            Asset.domain_id == domain_id
        )
    result = await db.execute(query)
    all_threats = result.scalars().all()

    if not all_threats:
        return {
            "validated": 0, "upgraded": 0, "downgraded": 0,
            "auto_resolved": 0, "tier_high": 0, "tier_medium": 0, "tier_low": 0,
        }

    # 자산별 그룹핑
    asset_groups: dict[int, list[Threat]] = defaultdict(list)
    for t in all_threats:
        asset_groups[t.asset_id].append(t)

    validated = 0
    upgraded = 0
    downgraded = 0
    auto_resolved = 0
    tier_high = 0
    tier_medium = 0
    tier_low = 0

    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)

    for asset_id, threats in asset_groups.items():
        for threat in threats:
            score, breakdown = _calculate_score_with_breakdown(threat, threats)

            # validation_score 업데이트 (0~100 → 0.0~1.0)
            threat.validation_score = round(score / 100, 2)

            # cross_sources 업데이트
            threat.cross_sources = breakdown.get("cross_source", {}).get("other_sources", [])

            # score_breakdown을 source_data에 저장 (감사 가능)
            sd = dict(threat.source_data or {})
            sd["score_breakdown"] = breakdown
            threat.source_data = sd

            # 3-tier 분류
            tier = breakdown["tier"]
            if tier == "HIGH":
                tier_high += 1
            elif tier == "MEDIUM":
                tier_medium += 1
            else:
                tier_low += 1

            # confidence 승격 (score >= 70)
            if score >= TIER_HIGH and threat.confidence == ThreatConfidence.UNCONFIRMED:
                threat.confidence = ThreatConfidence.CONFIRMED
                upgraded += 1

            # 심각도 다운그레이드 (Low tier + 현재 CRITICAL/HIGH)
            if tier == "LOW" and threat.severity in (ThreatSeverity.CRITICAL, ThreatSeverity.HIGH):
                if threat.severity == ThreatSeverity.CRITICAL:
                    threat.severity = ThreatSeverity.HIGH
                else:
                    threat.severity = ThreatSeverity.MEDIUM
                downgraded += 1

            # Silver-label FP → 자동 격리 (resolved)
            if breakdown.get("silver_label", {}).get("label") == "FP_proxy" and score < 20:
                threat.resolved_at = now
                auto_resolved += 1

            validated += 1

    await db.commit()
    logger.info(
        "Validation: %d total, %d upgraded, %d downgraded, %d auto-resolved | "
        "Tiers: H=%d M=%d L=%d",
        validated, upgraded, downgraded, auto_resolved,
        tier_high, tier_medium, tier_low,
    )
    return {
        "validated": validated,
        "upgraded": upgraded,
        "downgraded": downgraded,
        "auto_resolved": auto_resolved,
        "tier_high": tier_high,
        "tier_medium": tier_medium,
        "tier_low": tier_low,
    }
