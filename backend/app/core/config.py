"""Core configuration for SentinelX Forensics.

Loads settings from environment variables or .env file using pydantic-settings.
All configuration is centralized here for single-source-of-truth access.
"""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file.

    Attributes:
        APP_NAME: Canonical name of the application.
        APP_VERSION: Semantic version string.
        APP_DESCRIPTION: Short description for OpenAPI docs.
        DATABASE_URL: PostgreSQL connection string.
        REDIS_URL: Redis connection string for caching and Celery broker.
        OFFLINE_MODE: When True, skip external API calls and use cached/mock data.
        MODEL_PATH: Filesystem path to the DistilBERT phishing classifier.
        MAX_FILE_SIZE_MB: Maximum upload size in megabytes.
        API_V1_PREFIX: URL prefix for all v1 endpoints.
        CORS_ORIGINS: List of allowed CORS origins.
        SECRET_KEY: Secret used for JWT signing — must be overridden in production.
        ACCESS_TOKEN_EXPIRE_MINUTES: JWT token lifetime.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    APP_NAME: str = "SentinelX Forensics"
    APP_VERSION: str = "1.0.0"
    APP_DESCRIPTION: str = (
        "AI-powered email threat detection, geolocation, and forensic "
        "intelligence platform for SIH 2026."
    )

    DATABASE_URL: str = "postgresql://sentinelx:sentinelx@localhost:5432/sentinelx"
    REDIS_URL: str = "redis://localhost:6379/0"

    OFFLINE_MODE: bool = False
    MODEL_PATH: str = "./models/distilbert-phishing"
    MAX_FILE_SIZE_MB: int = 10

    API_V1_PREFIX: str = "/api/v1"
    CORS_ORIGINS: List[str] = ["http://localhost:3000", "http://localhost:5173"]

    SECRET_KEY: str = "sentinelx-dev-secret-change-in-production"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    UPLOAD_DIR: Path = Path("uploads")
    REPORTS_DIR: Path = Path("reports")

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: str | List[str]) -> List[str]:
        """Accept comma-separated string or list of origins."""
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v

    @property
    def max_file_size_bytes(self) -> int:
        """Maximum upload size in bytes."""
        return self.MAX_FILE_SIZE_MB * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    """Return cached singleton of Settings.

    Using lru_cache ensures the .env file is read only once per process,
    which is both faster and avoids repeated disk I/O.

    Returns:
        Settings instance with all configuration values.
    """
    return Settings()
