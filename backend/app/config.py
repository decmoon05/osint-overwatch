"""Application configuration via Pydantic Settings.

All credentials are loaded from environment variables (.env file in development).
No hardcoded secrets — per SECURE_CODING.md section 3.
"""

from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Resolve .env from this file's location so CWD doesn't matter
_THIS_DIR = Path(__file__).resolve().parent  # backend/app/
_BACKEND_DIR = _THIS_DIR.parent              # backend/
_PROJECT_DIR = _BACKEND_DIR.parent           # osint_overwatch/

_ENV_FILES = tuple(
    str(p) for p in [_PROJECT_DIR / ".env", _BACKEND_DIR / ".env"]
    if p.exists()
)

# Pre-load .env and inject into os.environ BEFORE pydantic-settings reads them.
# This ensures .env values win over shell env vars set by Claude Code
# (e.g. ANTHROPIC_API_KEY="", ANTHROPIC_BASE_URL="https://api.anthropic.com").
import os as _os

from dotenv import dotenv_values as _dotenv_values

_ANTHROPIC_KEYS = ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL")
for _envf in _ENV_FILES:
    _vals = _dotenv_values(_envf)
    for _k in _ANTHROPIC_KEYS:
        if _vals.get(_k):
            _os.environ[_k] = _vals[_k]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=_ENV_FILES or ("../.env", ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Database — MUST override via DATABASE_URL env var in production
    database_url: str

    # Redis — MUST override via REDIS_URL env var in production
    redis_url: str

    # Application
    environment: str = "development"
    log_level: str = "INFO"

    # Target — 모니터링 대상 도메인 (모든 수집기가 참조)
    target_domain: str = "example.ac.kr"

    # CORS — explicit origins only, never "*" (SECURE_CODING.md section 6.1)
    cors_origins: list[str] = ["http://localhost:3001"]

    # Phase 2 API keys (optional — collectors gracefully skip if not set)
    shodan_api_key: str | None = None
    censys_api_token: str | None = None
    github_token: str | None = None
    serper_api_key: str | None = None
    abuseipdb_api_key: str | None = None

    # AI report generation (optional — Claude API via LiteLLM proxy)
    anthropic_api_key: str | None = None
    anthropic_base_url: str | None = None
    anthropic_model: str | None = None

    # Phase 4: Discord webhook for alerts (optional)
    discord_webhook_url: str | None = None

    # Access Control — MUST be set via ADMIN_PASSWORD env var
    admin_password: str

    # Phase 4: Scheduler toggle
    scheduler_enabled: bool = True

    # Rate limiting
    rate_limit: str = "60/minute"

    # Shodan (dev 플랜: 월 100, Academic: 월 10,000)
    shodan_credit_reserve: int = 10
    shodan_max_ip_ranges: int = 10

    # HTTP timeouts (seconds)
    http_timeout: float = 60.0
    collector_timeout: float = 60.0
    nvd_timeout: float = 10.0

    @field_validator(
        "shodan_api_key", "censys_api_token", "github_token",
        "serper_api_key", "abuseipdb_api_key", "anthropic_api_key",
        "anthropic_base_url", "discord_webhook_url",
        mode="before",
    )
    @classmethod
    def empty_str_to_none(cls, v: str | None) -> str | None:
        """Treat empty environment variables as None."""
        if isinstance(v, str) and v.strip() == "":
            return None
        return v

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


settings = Settings()

# Default model
if not settings.anthropic_model:
    settings.anthropic_model = "claude-opus-4-6"
