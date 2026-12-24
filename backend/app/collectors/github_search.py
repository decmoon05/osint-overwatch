"""GitHub Search collector — detects code and credential leaks.

Searches GitHub for target-related code leaks and exposed credentials.
GitHub Search API, authenticated with a personal access token.
"""

import logging
import re
import time

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.collectors.base import BaseCollector
from app.config import settings
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.threat import Threat, ThreatConfidence, ThreatSeverity
from app.schemas.collector import CollectorResult, GithubCodeItem, GithubSearchResult

logger = logging.getLogger(__name__)

SENSITIVE_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*[\"']?\S+"),
    re.compile(r"(?i)(api[_-]?key|secret[_-]?key|token)\s*[=:]\s*[\"']?\S+"),
    re.compile(r"(?i)(jdbc|mysql|postgres|mongodb)://\S+"),
    re.compile(r"(?i)(PRIVATE KEY|ssh-rsa|ssh-ed25519)"),
]

# 플레이스홀더 값 — 이 값이 매칭되면 실제 키가 아니므로 CRITICAL이 아님
_PLACEHOLDER_VALUES = re.compile(
    r"(?i)(change[-_]?me|your[-_]?(key|token|secret|password)|"
    r"xxx+|placeholder|example|sample|dummy|test|todo|fixme|"
    r"insert[-_]?here|replace[-_]?me|fill[-_]?in|<[^>]+>|\*{3,}|\.{3,})"
)

# ── 오탐 필터: 보안 위협이 아닌 일반 공개 콘텐츠 ──
_FALSE_POSITIVE_FILE_PATTERNS = [
    # 자기소개·프로필
    "about.md", "readme.md", "profile.md", "resume.md", "cv.md",
    "index.md", "_pages/about",
    # 학술 자료 (LaTeX 논문, BibTeX 등)
    ".tex", ".bib", ".cls",
    # 문서/블로그 콘텐츠
    "_posts/", "blog/", "docs/",
    # emacs/에디터 번역자 목록
    "changelog", "tutorial.translators", "contributing.md",
    "leim/", "etc/tutorials/",
    # Gazebo/ROS 시뮬레이션 모델
    "model.config", "gazebo_models/", "models/zed",
    # PlanetLab/네트워크 실험 데이터
    "planetlab/", "hostnames/", "allnonsshable",
    # 학술 데이터셋 (논문 XML, JSON, 연구 데이터)
    "annotations/xml_files/", ".nxml", ".biotools.json",
    "searches/", "scholarly.html",
    # 위키/백과사전 미러
    "mirror/",
    # 크롬/다트 툴 자동생성 파일
    "chrome-device/", ".dart_tool/",
    # 위키피디아 분석/언어모델 데이터
    "lang_model/", "wikipedia_analysis/",
    # 대규모 도메인/대학 목록 데이터셋 (모든 대학 도메인이 포함된 파일)
    "university_domains", "duplicate_domains", "universities/",
    "domain_list", "porn-domains/", "allow.", "list.json",
    # 패키지 매니저/빌드 스크립트 (이메일 우연 포함)
    "makefile", "setup.py", "package.xml", ".yaml", ".cabal",
    # RFC/표준 문서 번역
    "rfc-translater/", "rfc", "html/rfc",
    # 연구 논문/데이터 텍스트 파일
    "papers_txt/", "readinglist", "data/data_", "reading_list",
    # 네트워크 프로빙/서베이 결과 (OS 핑거프린팅, VPN 게이트 등)
    "probing/", "os_fingerprinting/", "vpngate", "completed/",
    # 대학 관련 메타데이터 (ROR, MISP, rinvex)
    "ror-updates/", "ror-community", "misp-warninglists/",
    "warninglists/", "rinvex/",
    # 크롤러/스크래퍼 결과물
    "greasyfork", "archives/",
    # Kerberos/시스템 설정 (이메일 도메인 포함)
    "krb5.conf", "dot_bashrc", ".bashrc",
    # 이력서/자기소개
    "resume/", "cv/",
    # 환경변수 예시 파일 (실제 키가 아님)
    ".env.example", ".env.sample", ".env.template", ".env.dist",
    ".env.standalone.example", ".env.local.example", ".env.test",
    "example.env", "sample.env",
]

_FALSE_POSITIVE_REPO_PATTERNS = [
    # GitHub Pages 블로그
    ".github.io",
    # 대형 오픈소스 프로젝트
    "emacs", "qmole",
    # 대규모 데이터 레포 (모든 대학 도메인이 들어있음)
    "ror-community", "ror-updates",
    "misp/misp-warninglists",
    "rinvex/universities",
    "porn-domains",
    "pkgsrc",
    "all-cabal-metadata",
    # RFC/표준 문서
    "rfc-translater",
    # OS 서베이/핑거프린팅
    "os-survey", "os_fingerprinting",
    # AI/ML 데이터셋 (논문 텍스트)
    "chatgpt_qa", "evidence-inference",
    "recommender", "covid-19",
]


def _is_github_false_positive(file_path: str, repo_name: str) -> bool:
    """보안 위협이 아닌 일반 공개 콘텐츠 여부 판정."""
    path_lower = file_path.lower()
    repo_lower = repo_name.lower()

    for pat in _FALSE_POSITIVE_FILE_PATTERNS:
        if pat in path_lower:
            return True

    for pat in _FALSE_POSITIVE_REPO_PATTERNS:
        if pat in repo_lower:
            return True

    return False


def _build_search_queries(domain: str) -> list[dict]:
    """target_domain 기반 검색 쿼리 생성."""
    return [
        {
            "query": f'"{domain}"',
            "severity": ThreatSeverity.MEDIUM,
            "deduction": 7,
            "description": f"{domain} 관련 코드 공개 레포지토리 발견",
        },
        {
            "query": f'"{domain}" password OR secret OR api_key OR token',
            "severity": ThreatSeverity.CRITICAL,
            "deduction": 35,
            "description": f"{domain} 관련 크레덴셜 유출 의심",
        },
        {
            "query": f'"{domain}" filename:.env OR filename:config',
            "severity": ThreatSeverity.HIGH,
            "deduction": 25,
            "description": f"{domain} 관련 설정 파일 노출",
        },
    ]


class GithubSearchCollector(BaseCollector):
    """Detect code leaks and credential exposure via GitHub Search API."""

    source_name = "github_search"
    GITHUB_API = "https://api.github.com"

    def __init__(self, http_client: httpx.AsyncClient, db_session: AsyncSession, **kwargs):
        super().__init__(http_client, db_session, **kwargs)

    async def collect(self) -> CollectorResult:
        start_time = time.monotonic()

        if not settings.github_token:
            return CollectorResult(
                source=self.source_name,
                errors=1,
                duration_seconds=time.monotonic() - start_time,
                message="GITHUB_TOKEN not configured — skipping",
            )

        new_assets = 0
        new_threats = 0
        errors = 0

        for search_def in _build_search_queries(self.target_domain):
            # Check rate limit before each query
            remaining = await self._check_rate_limit()
            if remaining is not None and remaining < 5:
                self.logger.warning("GitHub rate limit low (%d remaining), stopping", remaining)
                break

            try:
                result = await self._search_code(search_def["query"])
                na, nt = await self._process_results(result.items, search_def)
                new_assets += na
                new_threats += nt
            except httpx.HTTPError as exc:
                self.logger.error("GitHub search failed for %r: %s", search_def["query"], exc)
                errors += 1

        await self.db.commit()
        duration = time.monotonic() - start_time

        return CollectorResult(
            source=self.source_name,
            new_assets=new_assets,
            errors=errors,
            duration_seconds=duration,
            message=f"Found {new_assets} new repos, {new_threats} threats",
        )

    async def _check_rate_limit(self) -> int | None:
        try:
            resp = await self._timed_request(
                "GET", f"{self.GITHUB_API}/rate_limit",
                headers={"Authorization": f"Bearer {settings.github_token}"},
            )
            resp.raise_for_status()
            data = resp.json()
            return data.get("resources", {}).get("search", {}).get("remaining")
        except httpx.HTTPError:
            return None

    async def _search_code(self, query: str) -> GithubSearchResult:
        resp = await self._timed_request(
            "GET", f"{self.GITHUB_API}/search/code",
            params={"q": query, "per_page": 30},
            headers={
                "Authorization": f"Bearer {settings.github_token}",
                "Accept": "application/vnd.github.text-match+json",
            },
        )
        resp.raise_for_status()
        return GithubSearchResult.model_validate(resp.json())

    async def _process_results(
        self, items: list[GithubCodeItem], search_def: dict
    ) -> tuple[int, int]:
        new_assets = 0
        new_threats = 0

        for item in items:
            repo_name = item.repository.get("full_name", "unknown")

            # 오탐 필터: 블로그 자기소개, 학술 LaTeX 등은 스킵
            # 단, 민감 패턴(password, api_key 등)이 있고 플레이스홀더가 아니면 필터 통과
            early_text = str(item.text_matches)
            has_sensitive_early = (
                any(pattern.search(early_text) for pattern in SENSITIVE_PATTERNS)
                and not _PLACEHOLDER_VALUES.search(early_text)
            )
            if not has_sensitive_early and _is_github_false_positive(item.path, repo_name):
                self.logger.debug("False positive skipped: %s/%s", repo_name, item.path)
                continue

            # 도메인 경계 검증: text_matches에 실제 target_domain이 포함되어야 함
            # GitHub API가 "example.ac.kr" 검색 시 "ac.kr" 부분 매칭으로 다른 도메인 결과 반환 방지
            match_fragments = " ".join(
                tm.get("fragment", "") for tm in (item.text_matches or [])
                if isinstance(tm, dict)
            ).lower()
            if (
                self.target_domain not in match_fragments
                and self.target_domain not in item.path.lower()
                and self.target_domain not in repo_name.lower()
            ):
                self.logger.debug(
                    "Domain boundary miss: %s not in %s/%s",
                    self.target_domain, repo_name, item.path,
                )
                continue

            # Upsert repository as asset
            existing = (await self.db.execute(
                select(Asset).where(
                    Asset.domain_id == self.domain_id,
                    Asset.asset_type == AssetType.CODE_REPO,
                    Asset.normalized_value == repo_name.lower(),
                )
            )).scalar_one_or_none()

            if existing:
                existing.last_seen_at = func.now()
                asset = existing
            else:
                asset = Asset(
                    domain_id=self.domain_id,
                    asset_type=AssetType.CODE_REPO,
                    value=repo_name,
                    normalized_value=repo_name.lower(),
                    source=self.source_name,
                    status=AssetStatus.IDENTIFIED,
                    metadata_={
                        "discovery_method": "github_code_search",
                        "html_url": item.html_url,
                        "file_path": item.path,
                    },
                )
                self.db.add(asset)
                await self.db.flush()
                new_assets += 1

            # Check for sensitive patterns in text matches
            severity = search_def["severity"]
            deduction = search_def["deduction"]

            text_content = str(item.text_matches)
            has_sensitive = any(
                pattern.search(text_content)
                for pattern in SENSITIVE_PATTERNS
            )
            # 플레이스홀더 값(change-me, your-key-here 등)은 실제 크레덴셜이 아님
            if has_sensitive and _PLACEHOLDER_VALUES.search(text_content):
                has_sensitive = False
                self.logger.debug("Placeholder value detected, not CRITICAL: %s/%s", repo_name, item.path)

            if has_sensitive:
                severity = ThreatSeverity.CRITICAL
                deduction = 35

            # Create threat
            title = f"코드 유출: {repo_name}/{item.path}"
            existing_threat = (await self.db.execute(
                select(Threat).where(
                    Threat.asset_id == asset.id,
                    Threat.title == title,
                    Threat.resolved_at.is_(None),
                )
            )).scalar_one_or_none()

            if not existing_threat:
                # 텍스트 매치에서 스니펫 추출
                snippet = ""
                matched_pattern = ""
                if item.text_matches:
                    for tm in item.text_matches:
                        if isinstance(tm, dict):
                            snippet = tm.get("fragment", "")[:300]
                            matches = tm.get("matches", [])
                            if matches and isinstance(matches[0], dict):
                                matched_pattern = matches[0].get("text", "")
                            break

                # 유형 및 설명 결정
                is_env_example = any(
                    x in item.path.lower()
                    for x in [".example", ".sample", ".template", ".dist"]
                )
                is_placeholder = _PLACEHOLDER_VALUES.search(text_content)

                if has_sensitive:
                    sensitive_label = "크레덴셜 유출 의심"
                elif is_env_example:
                    sensitive_label = "설정 템플릿 노출 (예시 파일)"
                else:
                    sensitive_label = "코드 노출"

                desc = (
                    f"■ GitHub 레포: {repo_name}\n"
                    f"■ 파일: {item.path}\n"
                    f"■ 유형: {sensitive_label}\n"
                    f"■ 설명: {search_def['description']}\n"
                )
                if matched_pattern:
                    desc += f"■ 매칭 패턴: {matched_pattern}\n"
                if snippet:
                    desc += f"■ 코드 미리보기: {snippet}\n"
                if is_env_example and not has_sensitive:
                    desc += (
                        "■ 참고: 예시 파일이라 실제 키 유출은 아니지만, "
                        "설정 구조(DB URL, 인증 방식, 내부 서비스 주소 등)가 "
                        "공격자에게 인프라 정보를 제공할 수 있음. "
                        "prod 환경에서 SSL/TLS 활성화, 쿠키 Secure 플래그, "
                        "시크릿 매니저 사용 여부를 확인할 것.\n"
                    )
                desc += f"■ 탐지 소스: GitHub Code Search API (패시브 검색)"

                threat = Threat(
                    asset_id=asset.id,
                    title=title,
                    description=desc,
                    severity=severity,
                    base_deduction=deduction,
                    exploit_multiplier=1.5 if has_sensitive else 1.0,
                    staleness_multiplier=1.0,
                    final_deduction=deduction * (1.5 if has_sensitive else 1.0),
                    confidence=ThreatConfidence.CONFIRMED,
                    source=self.source_name,
                    source_data={
                        "repo": repo_name,
                        "file_path": item.path,
                        "url": item.html_url,
                        "has_sensitive_pattern": has_sensitive,
                        "matched_pattern": matched_pattern,
                        "snippet": snippet,
                    },
                )
                self.db.add(threat)
                await self.db.flush()
                new_threats += 1

        return new_assets, new_threats
