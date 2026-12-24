"""Pydantic schemas for external API responses and collector results.

Per SECURE_CODING.md section 2: All external API responses MUST be validated
through Pydantic models. Unexpected fields are silently ignored (extra="ignore").
"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


# --- crt.sh response schema ---

class CrtshEntry(BaseModel):
    """Single entry from crt.sh JSON API response."""

    model_config = ConfigDict(extra="ignore")

    issuer_ca_id: int
    issuer_name: str
    common_name: str
    name_value: str  # May contain newline-separated domains
    serial_number: str
    not_before: datetime
    not_after: datetime
    entry_timestamp: datetime | None = None


# --- Whois/RDAP response schemas ---

class WhoisIpRange(BaseModel):
    """IP range discovered via Whois/KRNIC lookup."""

    model_config = ConfigDict(extra="ignore")

    range: str  # CIDR notation, e.g., "198.18.0.0/16"
    range_start: str | None = None
    range_end: str | None = None
    name: str | None = None
    description: str | None = None
    country: str = "KR"


class RdapEntity(BaseModel):
    """Organization entity from RDAP response."""

    model_config = ConfigDict(extra="ignore")

    handle: str | None = None
    name: str | None = None
    type: str | None = None


class WhoisResult(BaseModel):
    """Aggregated result from Whois/KRNIC discovery."""

    organization: str | None = None
    as_numbers: list[str] = Field(default_factory=list)
    ip_ranges: list[WhoisIpRange] = Field(default_factory=list)


# --- Shodan response schemas ---

class ShodanService(BaseModel):
    """Single service/port entry from Shodan host data."""

    model_config = ConfigDict(extra="ignore")

    port: int
    transport: str = "tcp"
    product: str | None = None
    version: str | None = None
    cpe: list[str] = Field(default_factory=list)
    data: str | None = None  # banner text
    vulns: dict[str, dict] | None = None


class ShodanHost(BaseModel):
    """Host entry from Shodan search results.

    NOTE: Shodan Search API returns one match per service (port).
    Each match has `data` as a banner string and `vulns` as a dict.
    """

    model_config = ConfigDict(extra="ignore")

    ip_str: str
    hostnames: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    port: int = 0  # this match's specific port
    os: str | None = None
    data: str | None = None  # banner text (string, not list)
    vulns: dict[str, dict] | None = None  # CVE ID → {cvss, verified, ...}
    location: dict | None = None  # {latitude, longitude, country_code, city, ...}


class ShodanSearchResult(BaseModel):
    """Top-level Shodan search API response."""

    model_config = ConfigDict(extra="ignore")

    matches: list[ShodanHost] = Field(default_factory=list)
    total: int = 0


# --- Censys response schemas ---

class CensysService(BaseModel):
    """Single service from Censys host."""

    model_config = ConfigDict(extra="ignore")

    port: int
    service_name: str | None = None
    transport_protocol: str = "TCP"
    certificate: str | None = None


class CensysHost(BaseModel):
    """Host entry from Censys search."""

    model_config = ConfigDict(extra="ignore")

    ip: str
    services: list[CensysService] = Field(default_factory=list)
    location: dict | None = None
    autonomous_system: dict | None = None
    last_updated_at: str | None = None


# --- GitHub Search response schemas ---

class GithubCodeItem(BaseModel):
    """Single code search result from GitHub."""

    model_config = ConfigDict(extra="ignore")

    name: str
    path: str
    html_url: str
    repository: dict
    text_matches: list[dict] = Field(default_factory=list)


class GithubSearchResult(BaseModel):
    """GitHub code search API response."""

    model_config = ConfigDict(extra="ignore")

    total_count: int = 0
    items: list[GithubCodeItem] = Field(default_factory=list)


# --- Serper.dev Google Search response schemas ---

class SerperSearchItem(BaseModel):
    """Single organic result from Serper.dev."""

    model_config = ConfigDict(extra="ignore")

    title: str
    link: str
    snippet: str | None = None
    position: int | None = None


class SerperSearchResult(BaseModel):
    """Serper.dev search API response."""

    model_config = ConfigDict(extra="ignore")

    organic: list[SerperSearchItem] = Field(default_factory=list)
    searchParameters: dict | None = None


# --- AbuseIPDB response schemas ---

class AbuseIPDBReport(BaseModel):
    """IP check result from AbuseIPDB API v2."""

    model_config = ConfigDict(extra="ignore")

    ipAddress: str
    isPublic: bool = True
    abuseConfidenceScore: int = 0
    countryCode: str | None = None
    isp: str | None = None
    domain: str | None = None
    totalReports: int = 0
    numDistinctUsers: int = 0
    lastReportedAt: str | None = None


class AbuseIPDBResponse(BaseModel):
    """Top-level AbuseIPDB API response wrapper."""

    model_config = ConfigDict(extra="ignore")

    data: AbuseIPDBReport


# --- Collector result ---

class CollectorResult(BaseModel):
    """Summary returned after a collector run."""

    source: str
    new_assets: int = 0
    updated_assets: int = 0
    errors: int = 0
    duration_seconds: float = 0.0
    message: str = ""
