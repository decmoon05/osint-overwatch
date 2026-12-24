"""Google Dork collector — detects sensitive page exposure via Serper.dev.

Uses Serper.dev (Google Search Results API) to run dork queries against the
target domain. Detects exposed admin pages, sensitive files, error messages, etc.
Free tier: 2,500 searches. Auth: API key via X-API-KEY header.
"""

import logging
import time

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.collectors.base import BaseCollector
from app.config import settings
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity
from app.schemas.collector import CollectorResult, SerperSearchItem, SerperSearchResult

logger = logging.getLogger(__name__)

# ── 오탐 필터: 공개 학술/도서관 페이지는 위협이 아님 ──
_FALSE_POSITIVE_TITLE_KEYWORDS = [
    # 학술 논문 (PDF)
    "[pdf]",
    "thesis", "dissertation", "논문",
    # 학회/저널
    "ieee", "acm", "springer", "arxiv", "conference", "proceedings",
    "journal", "symposium", "workshop",
    # 도서관 공개 페이지
    "도서관", "상세정보", "전자자료", "학위논문",
    # 공개 교육 자료
    "강의계획서", "수업계획", "syllabus", "course",
    # 공개 입학/행정 안내 (기밀 아님)
    "application guide", "입학안내", "admission", "brochure",
    "notes for successful applicants",
    # 학술검색 결과 페이지 (디렉토리 리스팅이 아님)
    "검색결과", "검색 결과",
]

# 정상 로그인 페이지 URL 패턴 (관리자 노출이 아닌 정상 인증 페이지)
_FALSE_POSITIVE_LOGIN_PATTERNS = [
    "/login.do", "/login.php", "/login.jsp",
    "/member/login", "/account/login",
    "/comm/login",
]

# 학술 검색/논문 DB (mfric 등 — 검색 결과 페이지를 디렉토리 리스팅으로 오탐)
_FALSE_POSITIVE_SEARCH_PATTERNS = [
    "/search/arz/result", "/search/detail/",
]


def _is_false_positive(title: str, url: str, domain: str) -> bool:
    """공개 학술 자료·도서관 페이지 등 오탐 여부 판정."""
    title_lower = title.lower()
    url_lower = url.lower()

    for kw in _FALSE_POSITIVE_TITLE_KEYWORDS:
        if kw in title_lower:
            return True

    for pat in _build_false_positive_urls(domain):
        if pat in url_lower:
            return True

    # 정상 로그인 페이지 (관리자 페이지가 아닌 일반 인증 페이지)
    for pat in _FALSE_POSITIVE_LOGIN_PATTERNS:
        if pat in url_lower:
            return True

    # 학술 검색 결과 페이지 (디렉토리 리스팅/관리자 페이지가 아님)
    for pat in _FALSE_POSITIVE_SEARCH_PATTERNS:
        if pat in url_lower:
            return True

    return False


def _build_dork_queries(domain: str) -> list[dict]:
    """target_domain 기반 Google Dork 쿼리 생성."""
    return [
        {
            "query": f"site:{domain} ext:sql OR ext:bak OR ext:env OR ext:log OR ext:conf",
            "severity": ThreatSeverity.CRITICAL,
            "deduction": 35,
            "title": "민감 파일 노출 (SQL/백업/환경설정)",
        },
        {
            "query": f"site:{domain} inurl:admin OR inurl:manage OR inurl:dashboard OR inurl:phpmyadmin",
            "severity": ThreatSeverity.HIGH,
            "deduction": 22,
            "title": "관리자 페이지 노출",
        },
        {
            "query": f"site:{domain} intitle:phpinfo OR inurl:phpinfo OR intitle:\"500 Internal Server Error\" OR inurl:debug",
            "severity": ThreatSeverity.MEDIUM,
            "deduction": 7,
            "title": "에러 메시지/디버그 정보 노출",
        },
        {
            "query": f"site:{domain} ext:pdf OR ext:xlsx OR ext:docx \"대외비\" OR \"기밀\" OR \"비공개\" OR \"restricted\"",
            "severity": ThreatSeverity.MEDIUM,
            "deduction": 8,
            "title": "기밀 문서 노출",
        },
        {
            "query": f"site:{domain} intitle:\"index of\" OR intitle:\"directory listing\"",
            "severity": ThreatSeverity.HIGH,
            "deduction": 18,
            "title": "디렉토리 리스팅 노출",
        },
    ]


def _build_false_positive_urls(domain: str) -> list[str]:
    """target_domain 기반 오탐 URL 패턴 생성."""
    return [
        "/library/", "/lib/", "/bbs/",
        f"library.{domain}",
        "scholar.google",
    ]


class GoogleDorkCollector(BaseCollector):
    """Detect sensitive page exposure via Serper.dev Google Search API."""

    source_name = "google_dork"
    SERPER_API = "https://google.serper.dev/search"

    def __init__(self, http_client: httpx.AsyncClient, db_session: AsyncSession, **kwargs):
        super().__init__(http_client, db_session, **kwargs)

    async def collect(self) -> CollectorResult:
        start_time = time.monotonic()

        if not settings.serper_api_key:
            return CollectorResult(
                source=self.source_name,
                errors=1,
                duration_seconds=time.monotonic() - start_time,
                message="SERPER_API_KEY not configured — skipping",
            )

        new_assets = 0
        new_threats = 0
        errors = 0

        for dork in _build_dork_queries(self.target_domain):
            try:
                result = await self._search(dork["query"])
                na, nt = await self._process_results(result.organic, dork)
                new_assets += na
                new_threats += nt
            except httpx.HTTPError as exc:
                self.logger.error("Serper search failed for %r: %s", dork["query"], exc)
                errors += 1

        await self.db.commit()
        duration = time.monotonic() - start_time

        return CollectorResult(
            source=self.source_name,
            new_assets=new_assets,
            errors=errors,
            duration_seconds=duration,
            message=f"Found {new_assets} new pages, {new_threats} threats",
        )

    async def _search(self, query: str) -> SerperSearchResult:
        """Search via Serper.dev POST API."""
        resp = await self._timed_request(
            "POST",
            self.SERPER_API,
            headers={
                "X-API-KEY": settings.serper_api_key,
                "Content-Type": "application/json",
            },
            json={"q": query, "num": 10},
        )
        resp.raise_for_status()
        return SerperSearchResult.model_validate(resp.json())

    async def _process_results(
        self, items: list[SerperSearchItem], dork: dict
    ) -> tuple[int, int]:
        new_assets = 0
        new_threats = 0

        for item in items:
            url = item.link

            # 오탐 필터: 공개 학술 자료·도서관 페이지 스킵
            if _is_false_positive(item.title, url, self.target_domain):
                self.logger.debug("False positive skipped: %s", item.title)
                continue

            # Upsert page as DOCUMENT asset
            existing = (await self.db.execute(
                select(Asset).where(
                    Asset.domain_id == self.domain_id,
                    Asset.asset_type == AssetType.DOCUMENT,
                    Asset.normalized_value == url.lower(),
                )
            )).scalar_one_or_none()

            if existing:
                existing.last_seen_at = func.now()
                asset = existing
            else:
                asset = Asset(
                    domain_id=self.domain_id,
                    asset_type=AssetType.DOCUMENT,
                    value=url,
                    normalized_value=url.lower(),
                    source=self.source_name,
                    status=AssetStatus.IDENTIFIED,
                    metadata_={
                        "discovery_method": "google_dork",
                        "title": item.title,
                        "snippet": item.snippet,
                    },
                )
                self.db.add(asset)
                await self.db.flush()
                new_assets += 1

            # Create threat
            existing_threat = (await self.db.execute(
                select(Threat).where(
                    Threat.asset_id == asset.id,
                    Threat.title == dork["title"],
                    Threat.resolved_at.is_(None),
                )
            )).scalar_one_or_none()

            if not existing_threat:
                # 파일 확장자 추출
                ext = url.rsplit(".", 1)[-1].lower() if "." in url.split("/")[-1] else ""
                detail_title = f"{dork['title']}: {url.split('/')[-1]}" if ext else dork["title"]
                desc = (
                    f"■ 노출 URL: {url}\n"
                    f"■ 탐지 쿼리: {dork['query']}\n"
                    f"■ 페이지 제목: {item.title}\n"
                    f"■ 내용 미리보기: {(item.snippet or '')[:300]}\n"
                    f"■ 탐지 소스: Google Dork (Serper.dev)"
                )
                threat = Threat(
                    asset_id=asset.id,
                    title=detail_title,
                    description=desc,
                    severity=dork["severity"],
                    base_deduction=dork["deduction"],
                    exploit_multiplier=1.0,
                    staleness_multiplier=1.0,
                    final_deduction=float(dork["deduction"]),
                    confidence=ThreatConfidence.UNCONFIRMED,
                    source=self.source_name,
                    source_data={
                        "url": url,
                        "title": item.title,
                        "snippet": item.snippet,
                        "dork_query": dork["query"],
                    },
                )
                self.db.add(threat)
                await self.db.flush()
                new_threats += 1

        return new_assets, new_threats
