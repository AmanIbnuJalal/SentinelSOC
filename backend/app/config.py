from functools import lru_cache
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "SentinelSOC"
    APP_VERSION: str = "1.0.0"

    DATABASE_URL: str = "sqlite:///./sentinelsoc.db"

    # External Intelligence Feeds
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY: str | None = None
    EPSS_API_URL: str = "https://api.first.org/data/v1/epss"
    CISA_KEV_URL: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    GITHUB_ADVISORIES_URL: str = "https://api.github.com/advisories"
    GITHUB_TOKEN: str | None = None
    OSV_API_URL: str = "https://api.osv.dev/v1/vulns"

    # Sync Configuration
    AUTO_SYNC_ON_STARTUP: bool = True
    NVD_INITIAL_LOOKBACK_DAYS: int = 7
    NVD_RESULTS_PER_PAGE: int = 2000
    NVD_SYNC_INTERVAL_MINUTES: int = 120
    EPSS_SYNC_INTERVAL_HOURS: int = 24
    KEV_SYNC_INTERVAL_HOURS: int = 24
    REQUEST_TIMEOUT_SECONDS: float = 30.0
    MAX_RETRIES: int = 3

    # Configurable Prioritization Thresholds (Initial Triage Rules)
    PRIORITY_P1_EPSS_MIN: float = 0.70
    PRIORITY_P1_CVSS_MIN: float = 9.0
    PRIORITY_P1_CVSS_EPSS_MIN: float = 0.50
    PRIORITY_P2_CVSS_MIN: float = 7.0
    PRIORITY_P2_EPSS_MIN: float = 0.10

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # AI Assistant
    LLM_API_URL: str | None = None
    LLM_API_KEY: str | None = None
    LLM_MODEL: str = "gpt-4o-mini"
    ADMIN_USERNAME: str | None = None
    ADMIN_PASSWORD: str | None = None
    ADMIN_SESSION_SECRET: str | None = None

    @field_validator("NVD_API_KEY", mode="before")
    @classmethod
    def empty_str_to_none(cls, v: str | None) -> str | None:
        if isinstance(v, str) and not v.strip():
            return None
        return v.strip() if isinstance(v, str) else v

    @field_validator("LLM_API_URL", "LLM_API_KEY", mode="before")
    @classmethod
    def normalize_llm_settings(cls, value: str | None) -> str | None:
        if isinstance(value, str):
            return value.strip() or None
        return value

    def get_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
