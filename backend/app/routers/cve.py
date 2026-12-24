"""CVE Detail Lookup via NVD API — separate router to avoid path conflicts."""

import re
from collections import OrderedDict

import httpx
from fastapi import APIRouter, HTTPException

router = APIRouter(prefix="/api/v1/cve", tags=["cve"])

_CVE_CACHE_MAX = 1000
_cve_cache: OrderedDict[str, dict] = OrderedDict()


@router.get("/{cve_id}")
async def get_cve_detail(cve_id: str):
    """Fetch CVE details from NVD API (cached in-memory)."""
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cve_id):
        raise HTTPException(status_code=400, detail="Invalid CVE ID format")

    if cve_id in _cve_cache:
        return _cve_cache[cve_id]

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
            )
            resp.raise_for_status()
            data = resp.json()

        vulns = data.get("vulnerabilities", [])
        if not vulns:
            raise HTTPException(status_code=404, detail="CVE not found")

        cve = vulns[0]["cve"]

        descriptions = cve.get("descriptions", [])
        desc_en = next((d["value"] for d in descriptions if d["lang"] == "en"), "")

        metrics = cve.get("metrics", {})
        cvss31 = metrics.get("cvssMetricV31", [{}])
        cvss2 = metrics.get("cvssMetricV2", [{}])
        cvss_data = (cvss31[0].get("cvssData", {}) if cvss31 and cvss31[0] else
                     cvss2[0].get("cvssData", {}) if cvss2 and cvss2[0] else {})

        affected = []
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if match.get("vulnerable"):
                        cpe = match.get("criteria", "")
                        parts = cpe.split(":")
                        if len(parts) >= 6:
                            vendor = parts[3].replace("_", " ").title()
                            product = parts[4].replace("_", " ").title()
                            vs = match.get("versionStartIncluding", "")
                            ve = match.get("versionEndIncluding", match.get("versionEndExcluding", ""))
                            affected.append({
                                "vendor": vendor,
                                "product": product,
                                "version_range": f"{vs} ~ {ve}" if vs or ve else parts[5] if parts[5] != "*" else "all",
                            })

        references = [
            {"url": ref["url"], "source": ref.get("source", ""), "tags": ref.get("tags", [])}
            for ref in cve.get("references", [])[:5]
        ]

        result = {
            "cve_id": cve_id,
            "description": desc_en,
            "cvss_score": cvss_data.get("baseScore"),
            "cvss_severity": cvss_data.get("baseSeverity", ""),
            "attack_vector": cvss_data.get("attackVector", ""),
            "attack_complexity": cvss_data.get("attackComplexity", ""),
            "privileges_required": cvss_data.get("privilegesRequired", ""),
            "user_interaction": cvss_data.get("userInteraction", ""),
            "scope": cvss_data.get("scope", ""),
            "confidentiality_impact": cvss_data.get("confidentialityImpact", ""),
            "integrity_impact": cvss_data.get("integrityImpact", ""),
            "availability_impact": cvss_data.get("availabilityImpact", ""),
            "affected_software": affected[:10],
            "references": references,
            "published": cve.get("published", ""),
            "last_modified": cve.get("lastModified", ""),
        }

        # Bounded cache — evict oldest when full
        if len(_cve_cache) >= _CVE_CACHE_MAX:
            _cve_cache.popitem(last=False)
        _cve_cache[cve_id] = result
        return result

    except httpx.HTTPStatusError as e:
        if e.response.status_code == 403:
            raise HTTPException(status_code=429, detail="NVD API rate limit exceeded")
        raise HTTPException(status_code=502, detail="NVD API error")
    except httpx.RequestError:
        raise HTTPException(status_code=502, detail="NVD API unreachable")
