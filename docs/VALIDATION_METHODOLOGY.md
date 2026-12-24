# 위협 점수 매기기와 오탐 줄이기

> 최종 업데이트: 2026-03-31

## 참고한 자료

1번은 개인 블로그 글이고, 2~4번은 논문입니다.

| # | 자료 | 참고한 내용 |
|---|------|----------|
| 1 | [Explainable OSINT Pipeline (Sharma, 2026)](https://medium.com/@ronak.d.sharma111/building-an-explainable-osint-pipeline-for-geospatial-attribution-of-malicious-infrastructure-6f1405dc7334) | 가산 모델, score_breakdown, silver-label, 3-tier 분류 |
| 2 | [Automated Assessment of OSINT Sources (PMC, 2020)](https://pmc.ncbi.nlm.nih.gov/articles/PMC7302822/) | 소스 신뢰도 평가, 시간 감쇠, 커뮤니티 합의 |
| 3 | [Automated OSINT Techniques (MDPI, 2025)](https://www.mdpi.com/2073-431X/14/10/430) | DBSCAN 클러스터링, GBDT 스코어링, 58% 트리아지 시간 감소 |
| 4 | [Contactless Vulnerability Analysis (J.UCS)](https://www.jucs.org/jucs_23_4/contactless_vulnerability_analysis_using/jucs_23_04_0404_0430_simon.pdf) | Google Dork + Shodan 통합, NVD 교차 검증 |

---

## 파이프라인 구조

```
수집 (02:00~06:00)
    ↓
NVD Enrichment (06:30) — CVE 상세 정보 보강
    ↓
교차 소스 검증 (06:45) — 이 문서의 핵심
    ↓
점수 재계산 (07:00)
    ↓
일일 요약 (20:00)
```

---

## 스코어링 공식

**Explainable OSINT Pipeline (Sharma, 2026) 글의 가산 모델을 따랐습니다:**

```
S_raw = Base + W_src + C_cross + C_evidence - P_penalty ± Silver_label
S_final = clamp(S_raw, 0, 100)
```

### 1. Base (기본 점수): 10점

모든 위협에 기본 부여.

### 2. Source Weight (소스 가중치): 5~20점

| 소스 | 점수 | 근거 |
|------|------|------|
| Shodan | 20 | 직접 배너 수집, 기술적 데이터 |
| Censys | 18 | 호스트 인텔리전스 |
| crt.sh | 15 | 인증서 투명성 로그 (사실 데이터) |
| WHOIS/KRNIC | 15 | 등록 기관 공식 데이터 |
| AbuseIPDB | 12 | 커뮤니티 신고 기반 |
| GitHub Search | 10 | 코드 존재 확인, 맥락 필요 |
| Google Dork | 5 | 검색 결과만, 접근 미확인 |

### 3. Cross-Source Bonus (교차 소스): 0~25점

같은 자산(asset_id)에 대해 다른 소스의 위협이 존재하면 가산.

| 추가 소스 수 | 보너스 |
|-------------|--------|
| 0 (단독) | 0점 |
| 1개 | 10점 |
| 2개 | 18점 |
| 3개+ | 25점 |

### 4. Evidence Quality (증거 품질): 0~25점

| 증거 | 점수 |
|------|------|
| CVE ID 존재 | +8 |
| NVD enrichment 완료 | +6 |
| CVSS 점수 확인 | +6 |
| 민감 패턴 매칭 (크레덴셜) | +5 |

### 5. Penalty (감점): 0~28점

| 감점 요인 | 점수 |
|-----------|------|
| 설명 없음/매우 짧음 | -5 |
| .env.example 등 예시 파일 | -8 |
| 플레이스홀더 값 (change-me) | -10 |
| 신뢰도 낮은 단독 소스 | -5 |

### 6. Silver-label (자동 TP/FP 판별)

**정답 자료 대신 쓰는 기준:**

**TP proxy (+15점):** 거의 확실한 위협
- CVSS >= 9.0인 CVE
- 위험 포트 (3306, 5432, 6379, 27017, 23) 외부 노출
- 실제 크레덴셜 패턴 매칭 (.example 파일 제외)

**FP proxy (-20점):** 거의 확실한 오탐
- .env.example + 플레이스홀더 조합
- 대규모 데이터셋 레포 (ror-community, MISP, rinvex 등)
- Google Dork 정상 로그인 페이지
- Google Dork 학술 검색 결과 페이지

---

## 3-tier 분류

**같은 글의 기준값을 그대로 썼습니다:**

| Tier | 점수 범위 | 의미 | 조치 |
|------|-----------|------|------|
| **HIGH** | >= 70 | 높은 신뢰도 위협 | 분석가 리뷰, 차단 고려, CONFIRMED 승격 |
| **MEDIUM** | 40~69 | 중간 신뢰도 | 모니터링, 추가 수집 대기 |
| **LOW** | < 40 | 낮은 신뢰도 | 대시보드에서 흐리게 표시 |

**자동 격리:** FP proxy 매칭 + score < 20 → `resolved_at` 자동 설정 (오탐 제거)

---

## score_breakdown (감사 투명성)

**각 위협의 source_data에 점수 산출 근거 저장:**

```json
{
  "score_breakdown": {
    "base": 10,
    "source_weight": {"source": "google_dork", "points": 5},
    "cross_source": {"other_sources": [], "count": 0, "points": 0},
    "evidence": {"details": [], "points": 0},
    "penalty": {"details": ["Single low-reliability source: -5"], "points": -5},
    "silver_label": {"label": "FP_proxy", "points": -20},
    "raw_score": -10,
    "final_score": 0,
    "tier": "LOW"
  }
}
```

분석가가 "왜 이 위협이 LOW인지" 모든 요소를 추적 가능.

---

## 구현 파일

| 파일 | 역할 |
|------|------|
| `backend/app/services/threat_validation_service.py` | 검증 엔진 (전체 로직) |
| `backend/app/models/threat.py` | validation_score, cross_sources 필드 |
| `backend/app/services/scoring_service.py` | compute_final_deduction에 validation_score 반영 |
| `backend/app/scheduler.py` | 매일 06:45 자동 검증 |
| `backend/app/routers/collectors.py` | POST /collectors/validate 수동 실행 |
| `frontend/src/pages/Operations.tsx` | VALIDATE 버튼 + tier 결과 표시 |

---

## 향후 개선 방향

1. **ML 모델 도입** (MDPI 논문): GBDT로 validation_score 동적 학습 → 수동 가중치 대체
2. **DBSCAN 클러스터링** (MDPI 논문): 자산 그룹핑 후 이상치 자동 탐지
3. **시간 감쇠** (PMC 논문): 오래된 소스 데이터의 신뢰도 자동 감소
4. **분석가 피드백 루프**: resolve/false-positive 판단을 학습 데이터로 활용
