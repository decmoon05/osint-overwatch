"""NVD Enrichment Service — CVE 상세 정보를 별도로 보강.

수집기(Shodan 등)가 CVE ID만 빠르게 저장한 후,
이 서비스가 NVD API에서 CVSS 점수, 설명, 영향 소프트웨어를 조회하여 위협 정보를 업데이트.

NVD API rate limit: 5 requests/30s (API key 없이) → 0.7초 간격.
수집과 분리되어 백그라운드에서 실행.
"""

import asyncio
import logging
from collections import OrderedDict

import httpx
from sqlalchemy import select, and_
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.threat import Threat, ThreatSeverity

logger = logging.getLogger(__name__)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# 세션 캐시 (최대 2000건)
_nvd_cache: OrderedDict[str, tuple[float | None, str, str]] = OrderedDict()
_CACHE_MAX = 2000


def _cvss_to_severity(cvss: float | None) -> tuple[ThreatSeverity, int, float]:
    """CVSS → (severity, base_deduction, exploit_multiplier)."""
    if cvss is None:
        return ThreatSeverity.MEDIUM, 10, 1.0
    if cvss >= 9.0:
        return ThreatSeverity.CRITICAL, 35, 1.5
    if cvss >= 7.0:
        return ThreatSeverity.HIGH, 22, 1.2
    return ThreatSeverity.MEDIUM, 10, 1.0


async def _lookup_nvd(
    client: httpx.AsyncClient, cve_id: str
) -> tuple[float | None, str, str]:
    """NVD API에서 CVSS + 설명 + 소프트웨어 조회. 캐시 사용."""
    if cve_id in _nvd_cache:
        _nvd_cache.move_to_end(cve_id)
        return _nvd_cache[cve_id]

    try:
        resp = await client.get(NVD_API, params={"cveId": cve_id}, timeout=10)
        resp.raise_for_status()
        data = resp.json()

        vulns = data.get("vulnerabilities", [])
        if not vulns:
            result = (None, "", "")
            _cache_put(cve_id, result)
            return result

        cve_data = vulns[0].get("cve", {})

        # 설명
        descriptions = cve_data.get("descriptions", [])
        desc_en = next((d["value"] for d in descriptions if d["lang"] == "en"), "")

        # 소프트웨어
        product = ""
        for config in cve_data.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if match.get("vulnerable"):
                        parts = match.get("criteria", "").split(":")
                        if len(parts) >= 5:
                            product = parts[4].replace("_", " ")
                            break
                if product:
                    break
            if product:
                break

        # CVSS
        metrics = cve_data.get("metrics", {})
        score: float | None = None
        for key in ("cvssMetricV31", "cvssMetricV30"):
            items = metrics.get(key, [])
            if items:
                s = items[0].get("cvssData", {}).get("baseScore")
                if s is not None:
                    score = float(s)
                    break
        if score is None:
            v2 = metrics.get("cvssMetricV2", [])
            if v2:
                s = v2[0].get("cvssData", {}).get("baseScore")
                if s is not None:
                    score = float(s)

        result = (score, desc_en, product)
        _cache_put(cve_id, result)
        return result

    except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
        logger.debug("NVD lookup failed for %s: %s", cve_id, exc)
        result = (None, "", "")
        _cache_put(cve_id, result)
        return result
    finally:
        await asyncio.sleep(0.7)


def _cache_put(cve_id: str, value: tuple[float | None, str, str]) -> None:
    if len(_nvd_cache) >= _CACHE_MAX:
        _nvd_cache.popitem(last=False)
    _nvd_cache[cve_id] = value


async def enrich_threats(db: AsyncSession, domain_id: int | None = None) -> dict:
    """DB에서 CVE ID가 있지만 enrichment 안 된 위협을 NVD로 보강.

    Returns: {"enriched": int, "skipped": int, "errors": int}
    domain_id가 지정되면 해당 도메인의 위협만 보강.
    """
    # CVE ID가 있고, description이 아직 간단한 형태인 위협 조회
    query = select(Threat).where(
        and_(
            Threat.cve_id.isnot(None),
            Threat.resolved_at.is_(None),
            # enrichment 안 된 것: description에 '■' 마커가 없는 것
            ~Threat.description.contains("■ CVE:"),
        )
    )
    if domain_id is not None:
        query = query.join(Asset, Threat.asset_id == Asset.id).where(
            Asset.domain_id == domain_id
        )
    result = await db.execute(query.order_by(Threat.detected_at.desc()))
    threats = result.scalars().all()

    if not threats:
        return {"enriched": 0, "skipped": 0, "errors": 0}

    enriched = 0
    skipped = 0
    errors = 0

    async with httpx.AsyncClient(timeout=15) as client:
        for threat in threats:
            try:
                cvss, nvd_desc, nvd_product = await _lookup_nvd(client, threat.cve_id)

                if not nvd_desc:
                    skipped += 1
                    continue

                # severity/deduction 업데이트
                severity, deduction, multiplier = _cvss_to_severity(cvss)
                threat.severity = severity
                threat.base_deduction = deduction
                threat.exploit_multiplier = multiplier
                threat.final_deduction = deduction * multiplier

                # source_data에 cvss 추가
                sd = threat.source_data or {}
                sd["cvss"] = cvss
                threat.source_data = sd

                # title/description enrichment
                ip = sd.get("ip", "")
                if nvd_product:
                    threat.title = f"[{nvd_product}] {threat.cve_id} (CVSS {cvss})"
                else:
                    threat.title = f"{threat.cve_id} (CVSS {cvss})"

                threat.description = (
                    f"■ CVE: {threat.cve_id} (CVSS {cvss})\n"
                    f"■ 대상 IP: {ip}\n"
                    f"■ 영향받는 소프트웨어: {nvd_product or 'N/A'}\n"
                    f"■ 설명: {nvd_desc[:500]}\n"
                    f"■ 탐지 소스: Shodan (패시브 배너 분석)"
                )

                enriched += 1

            except Exception as exc:
                logger.warning("Enrichment failed for %s: %s", threat.cve_id, exc)
                errors += 1

    await db.commit()
    logger.info("NVD enrichment: %d enriched, %d skipped, %d errors", enriched, skipped, errors)
    return {"enriched": enriched, "skipped": skipped, "errors": errors}
