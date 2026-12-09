"""
Centralized configuration for UEBA-VELOX.

Loads environment variables and provides application-wide settings.
"""

import math
import os
from pathlib import Path
from dataclasses import dataclass

from dotenv import load_dotenv


# 1. PROJECT ROOT AND ENVIRONMENT

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Load .env from the project root, regardless of the
# directory from which the application is executed.
load_dotenv(PROJECT_ROOT / ".env", override=False)


# 2. HELPER FUNCTIONS

def get_bool_env(name: str, default: bool) -> bool:
    """Read and convert an environment variable to boolean."""

    value = os.getenv(name)

    if value is None:
        return default

    value = value.strip().lower()

    if value in ("true", "1", "yes"):
        return True

    if value in ("false", "0", "no"):
        return False

    raise ValueError(
        f"Invalid boolean value for {name}"
    )


def get_int_env(name: str, default: int) -> int:
    """Read and convert an environment variable to integer."""

    value = os.getenv(name)

    if value is None:
        return default

    try:
        return int(value)
    except ValueError:
        raise ValueError(
            f"{name} must contain a valid integer."
        )


def get_float_env(name: str, default: float) -> float:
    """Read and convert an environment variable to finite float."""

    value = os.getenv(name)

    if value is None:
        return default

    try:
        parsed = float(value)
    except ValueError:
        raise ValueError(
            f"{name} must contain a valid floating-point number."
        )

    if not math.isfinite(parsed):
        raise ValueError(
            f"{name} must contain a finite floating-point number."
        )

    return parsed


# 3. ELASTICSEARCH CONFIGURATION

@dataclass(frozen=True)
class ElasticsearchConfig:

    url: str = os.getenv(
        "ELASTICSEARCH_URL", ""
    ).strip()

    username: str = os.getenv(
        "ELASTICSEARCH_USERNAME", ""
    ).strip()

    password: str = os.getenv(
        "ELASTICSEARCH_PASSWORD", ""
    )

    verify_certs: bool = get_bool_env(
        "ELASTICSEARCH_VERIFY_CERTS", True
    )

    ca_certs: str | None = os.getenv(
        "ELASTICSEARCH_CA_CERTS"
    )

    request_timeout: int = get_int_env(
        "ELASTICSEARCH_REQUEST_TIMEOUT", 60
    )

    max_retries: int = get_int_env(
        "ELASTICSEARCH_MAX_RETRIES", 3
    )

    retry_on_timeout: bool = get_bool_env(
        "ELASTICSEARCH_RETRY_ON_TIMEOUT", True
    )

# 4. ANALYSIS CONFIGURATION

@dataclass(frozen=True)
class AnalysisConfig:

    # Default period when the dashboard does not
    # provide a custom analysis date range.
    default_lookback_days: int = get_int_env(
        "DEFAULT_ANALYSIS_LOOKBACK_DAYS", 30
    )

    # Maximum permitted analysis window for the
    # initial application configuration.
    max_lookback_days: int = get_int_env(
        "MAX_ANALYSIS_LOOKBACK_DAYS", 90
    )

    # Persistent entity risk lookback horizon (days) and exponential decay half-life (days).
    risk_lookback_days: int = get_int_env(
        "RISK_LOOKBACK_DAYS", 30
    )

    risk_half_life_days: float = get_float_env(
        "RISK_HALF_LIFE_DAYS", 7.0
    )


# 5. EXTRACTION CONFIGURATION

@dataclass(frozen=True)
class ExtractionConfig:

    default_page_size: int = get_int_env(
        "EXTRACTION_PAGE_SIZE", 1000
    )

    max_page_size: int = get_int_env(
        "EXTRACTION_MAX_PAGE_SIZE", 5000
    )


# 6. INGESTION CONFIGURATION

@dataclass(frozen=True)
class IngestionConfig:

    checkpoint_db_path: Path = Path(
        os.getenv(
            "INGESTION_CHECKPOINT_DB",
            str(PROJECT_ROOT / "data" / "metadata" / "ingestion.db")
        )
    ).expanduser()

    overlap_minutes: int = get_int_env(
        "INGESTION_OVERLAP_MINUTES", 5
    )

    pit_keep_alive: str = os.getenv(
        "INGESTION_PIT_KEEP_ALIVE", "2m"
    ).strip()


# 7. FEATURE STORE CONFIGURATION

@dataclass(frozen=True)
class FeatureStoreConfig:

    hmac_key: str = os.getenv(
        "FEATURE_STORE_HMAC_KEY", ""
    ).strip()

    default_window_minutes: int = get_int_env(
        "FEATURE_WINDOW_MINUTES", 15
    )


# 8. API CONFIGURATION

@dataclass(frozen=True)
class ApiConfig:

    cors_origins: str = os.getenv(
        "UEBA_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).strip()

    rate_limit_per_minute: int = get_int_env(
        "UEBA_RATE_LIMIT_PER_MINUTE", 120
    )

    viewer_token: str = os.getenv("UEBA_VIEWER_TOKEN", "").strip()
    analyst_token: str = os.getenv("UEBA_ANALYST_TOKEN", "").strip()
    admin_token: str = os.getenv("UEBA_ADMIN_TOKEN", "").strip()

    analytics_db_path: Path = Path(
        os.getenv(
            "UEBA_ANALYTICS_DB",
            str(PROJECT_ROOT / "data" / "metadata" / "ueba_analytics.db"),
        )
    ).expanduser()


# 9. APPLICATION CONFIGURATION

@dataclass(frozen=True)
class AppConfig:

    app_name: str = "UEBA-VELOX"

    environment: str = os.getenv(
        "APP_ENV", "development"
    )

    elasticsearch: ElasticsearchConfig = ElasticsearchConfig()

    analysis: AnalysisConfig = AnalysisConfig()

    extraction: ExtractionConfig = ExtractionConfig()

    ingestion: IngestionConfig = IngestionConfig()

    feature_store: FeatureStoreConfig = FeatureStoreConfig()

    api: ApiConfig = ApiConfig()


# 9. CENTRAL SETTINGS OBJECT

settings = AppConfig()


# 10. CONFIGURATION VALIDATION

def validate_elasticsearch_config() -> None:
    """Validate required Elasticsearch configuration."""

    es = settings.elasticsearch

    missing = []

    if not es.url:
        missing.append("ELASTICSEARCH_URL")

    if not es.username:
        missing.append("ELASTICSEARCH_USERNAME")

    if not es.password:
        missing.append("ELASTICSEARCH_PASSWORD")

    if missing:
        raise ValueError(
            "Missing required environment variables: "
            + ", ".join(missing)
        )

    if not es.url.startswith(("http://", "https://")):
        raise ValueError(
            "ELASTICSEARCH_URL must start with "
            "http:// or https://"
        )

    if settings.environment.strip().lower() == "production":
        if not es.url.startswith("https://"):
            raise ValueError(
                "ELASTICSEARCH_URL must use https:// in production."
            )

        if not es.verify_certs:
            raise ValueError(
                "ELASTICSEARCH_VERIFY_CERTS cannot be disabled in production."
            )

    if es.request_timeout <= 0:
        raise ValueError(
            "Elasticsearch request timeout must be positive."
        )

    if es.max_retries < 0:
        raise ValueError(
            "Elasticsearch max retries cannot be negative."
        )

    if es.ca_certs and not Path(es.ca_certs).is_file():
        raise ValueError(
            "Configured Elasticsearch CA certificate "
            "file does not exist."
        )


# 11. APPLICATION SETTINGS VALIDATION

def validate_app_config() -> None:
    """Validate analysis and extraction settings."""

    analysis = settings.analysis
    extraction = settings.extraction
    ingestion = settings.ingestion

    feature_store = settings.feature_store

    if len(feature_store.hmac_key.encode("utf-8")) < 32:
        raise ValueError(
            "Feature Store HMAC key must contain "
            "at least 32 bytes."
        )

    if feature_store.default_window_minutes <= 0:
        raise ValueError(
            "Feature Store window duration must be positive."
        )

    if ingestion.overlap_minutes < 0:
        raise ValueError(
            "Ingestion overlap cannot be negative."
        )

    if not ingestion.pit_keep_alive:
        raise ValueError(
            "PIT keep_alive cannot be empty."
        )

    if not ingestion.pit_keep_alive.endswith(("s", "m", "h")):
        raise ValueError(
            "PIT keep_alive must use seconds, minutes or hours."
        )

    if analysis.default_lookback_days <= 0:
        raise ValueError(
            "Default analysis lookback must be positive."
        )

    if analysis.max_lookback_days < analysis.default_lookback_days:
        raise ValueError(
            "Maximum analysis period cannot be smaller "
            "than the default analysis period."
        )

    if analysis.risk_lookback_days <= 0:
        raise ValueError(
            "Risk lookback days must be positive."
        )

    if not math.isfinite(analysis.risk_half_life_days) or analysis.risk_half_life_days <= 0.0:
        raise ValueError(
            "Risk half-life days must be finite and positive."
        )

    if extraction.default_page_size <= 0:
        raise ValueError(
            "Default extraction page size must be positive."
        )

    if extraction.max_page_size < extraction.default_page_size:
        raise ValueError(
            "Maximum page size cannot be smaller "
            "than the default page size."
        )
