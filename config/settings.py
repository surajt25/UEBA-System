"""
Centralized configuration for UEBA-VELOX.

Loads environment variables and provides application-wide settings.
"""

import base64
import hashlib
import math
import os
import re
from pathlib import Path
from dataclasses import dataclass
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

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


# 7B. IDENTITY VAULT CONFIGURATION AND KEY VALIDATORS

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HEX_32B_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_STD_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_URL_B64_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_PLACEHOLDER_MARKERS = (
    "your_",
    "replace_",
    "change_me",
    "changeme",
    "placeholder",
    "example",
    "dummy",
    "sample",
    "todo",
)


def validate_key_id(
    key_id: str,
    *,
    field_name: str = "IDENTITY_VAULT_ACTIVE_KEY_ID",
) -> str:
    """Validate an explicit non-secret Identity Vault key identifier."""
    if not isinstance(key_id, str):
        raise ValueError(f"{field_name} must be a string.")
    cleaned = key_id.strip()
    if not cleaned or not _KEY_ID_RE.fullmatch(cleaned):
        raise ValueError(
            f"{field_name} must be 1-64 characters matching [A-Za-z0-9._-] "
            "and start with an alphanumeric character."
        )
    return cleaned


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if any(lowered.startswith(prefix) or prefix in lowered for prefix in _PLACEHOLDER_MARKERS):
        return True
    if (lowered.startswith("<") and lowered.endswith(">")) or (
        lowered.startswith("[") and lowered.endswith("]")
    ):
        return True
    return False


def _is_weak_aes256_key(raw_bytes: bytes) -> bool:
    """
    Reject obviously degenerate key patterns (all-zeros, short repeating blocks,
    constant arithmetic progressions, or <8 distinct byte values).

    Note: this is a basic structural sanity check, NOT a cryptographic entropy
    estimator. Operators must still generate keys with a CSPRNG.
    """
    if len(set(raw_bytes)) < 8:
        return True
    for period in (1, 2, 4, 8, 16):
        if raw_bytes == raw_bytes[:period] * (32 // period):
            return True
    step = (raw_bytes[1] - raw_bytes[0]) % 256
    if all((raw_bytes[i] - raw_bytes[i - 1]) % 256 == step for i in range(1, 32)):
        return True
    return False


def parse_aes256_key_material(
    raw_key: str,
    *,
    field_name: str = "IDENTITY_VAULT_ENCRYPTION_KEY",
) -> bytes:
    """
    Decode and strictly validate a 32-byte AES-256 key encoded as:
      - 64-character hexadecimal
      - Canonical standard Base64 (44 chars with '=', or unpadded 43 chars)
      - Canonical Base64URL (44 chars with '=', or unpadded 43 chars)

    Rejects mixed alphabets, malformed/excess padding, non-canonical trailing
    padding bits, placeholders, and obvious weak patterns. Never exposes secret
    material in exceptions or logs.
    """
    if not isinstance(raw_key, str) or not raw_key.strip():
        raise ValueError(f"{field_name} cannot be empty.")

    cleaned = raw_key.strip()
    if _looks_like_placeholder(cleaned):
        raise ValueError(f"{field_name} contains a placeholder value.")

    decoded: Optional[bytes] = None
    if _HEX_32B_RE.fullmatch(cleaned):
        decoded = bytes.fromhex(cleaned)
    elif _STD_B64_RE.fullmatch(cleaned) or _URL_B64_RE.fullmatch(cleaned):
        is_std_only = ("+" in cleaned) or ("/" in cleaned)
        is_url_only = ("-" in cleaned) or ("_" in cleaned)
        if is_std_only and is_url_only:
            raise ValueError(
                f"{field_name} mixes standard Base64 and Base64URL alphabets."
            )

        normalized = cleaned.replace("-", "+").replace("_", "/")
        rem = len(normalized) % 4
        if rem == 1:
            raise ValueError(
                f"{field_name} has invalid Base64/Base64URL length."
            )
        has_padding = "=" in normalized
        if rem in (2, 3):
            if has_padding:
                raise ValueError(
                    f"{field_name} has malformed Base64/Base64URL padding."
                )
            normalized += "=" * (4 - rem)

        try:
            decoded = base64.b64decode(normalized, validate=True)
        except Exception as exc:
            raise ValueError(
                f"{field_name} is not valid Base64/Base64URL-encoded key material."
            ) from exc

        if len(decoded) != 32:
            raise ValueError(
                f"{field_name} must decode to exactly 32 bytes (256 bits)."
            )

        if is_url_only:
            canonical_padded = base64.urlsafe_b64encode(decoded).decode("ascii")
        else:
            canonical_padded = base64.b64encode(decoded).decode("ascii")
        expected = canonical_padded if has_padding else canonical_padded.rstrip("=")
        if cleaned != expected:
            raise ValueError(
                f"{field_name} is not a canonical Base64/Base64URL encoding."
            )
    else:
        raise ValueError(
            f"{field_name} must be a Base64/Base64URL string or 64-character hex string "
            "encoding 32 bytes."
        )

    if len(decoded) != 32:
        raise ValueError(
            f"{field_name} must decode to exactly 32 bytes (256 bits)."
        )

    if _is_weak_aes256_key(decoded):
        raise ValueError(
            f"{field_name} rejected due to weak or repeated key bytes."
        )

    return decoded


def parse_previous_vault_keys(
    raw_value: str,
    *,
    active_key_id: Optional[str] = None,
) -> dict[str, bytes]:
    """
    Parse `IDENTITY_VAULT_PREVIOUS_KEYS` formatted as:
      `<key_id_1>:<encoded_key_1>,<key_id_2>:<encoded_key_2>`
    """
    if not isinstance(raw_value, str):
        raise ValueError("IDENTITY_VAULT_PREVIOUS_KEYS must be a string.")
    if active_key_id is not None and not isinstance(active_key_id, str):
        raise ValueError("IDENTITY_VAULT_ACTIVE_KEY_ID must be a string.")

    cleaned = raw_value.strip()
    if not cleaned:
        return {}

    validated_active_id = (
        validate_key_id(active_key_id, field_name="IDENTITY_VAULT_ACTIVE_KEY_ID")
        if active_key_id is not None and active_key_id.strip()
        else None
    )

    parsed: dict[str, bytes] = {}
    for segment in cleaned.split(","):
        part = segment.strip()
        if not part:
            raise ValueError(
                "IDENTITY_VAULT_PREVIOUS_KEYS contains an empty entry."
            )
        kid_raw, sep, key_raw = part.partition(":")
        if not sep or ":" in key_raw or not key_raw.strip():
            raise ValueError(
                "Malformed entry in IDENTITY_VAULT_PREVIOUS_KEYS; expected '<key_id>:<encoded_key>'."
            )
        kid = validate_key_id(
            kid_raw, field_name="IDENTITY_VAULT_PREVIOUS_KEYS key_id"
        )
        if kid in parsed:
            raise ValueError(
                f"Duplicate key ID '{kid}' in IDENTITY_VAULT_PREVIOUS_KEYS."
            )
        if validated_active_id is not None and kid == validated_active_id:
            raise ValueError(
                f"Active key ID '{kid}' cannot also appear in IDENTITY_VAULT_PREVIOUS_KEYS."
            )
        parsed[kid] = parse_aes256_key_material(
            key_raw,
            field_name=f"IDENTITY_VAULT_PREVIOUS_KEYS[{kid}]",
        )
    return parsed


@dataclass(frozen=True)
class IdentityVaultConfig:
    """Identity Vault encryption and legacy compatibility configuration."""

    enabled: bool = get_bool_env(
        "IDENTITY_VAULT_ENABLED", True
    )

    encryption_key: str = os.getenv(
        "IDENTITY_VAULT_ENCRYPTION_KEY", ""
    ).strip()

    active_key_id: str = os.getenv(
        "IDENTITY_VAULT_ACTIVE_KEY_ID", "vault-key-01"
    ).strip()

    # Comma-separated '<key_id>:<encoded_32B_key>' list for decryption during key rotation.
    previous_keys: str = os.getenv(
        "IDENTITY_VAULT_PREVIOUS_KEYS", ""
    ).strip()

    # Controls read-only legacy v1 token decryption during migration; never enables new v1 encryption.
    allow_legacy_v1: bool = get_bool_env(
        "IDENTITY_VAULT_ALLOW_LEGACY_V1", True
    )


_DAY_NAME_MAP: dict[str, int] = {
    "0": 0, "mon": 0, "monday": 0,
    "1": 1, "tue": 1, "tuesday": 1,
    "2": 2, "wed": 2, "wednesday": 2,
    "3": 3, "thu": 3, "thursday": 3,
    "4": 4, "fri": 4, "friday": 4,
    "5": 5, "sat": 5, "saturday": 5,
    "6": 6, "sun": 6, "sunday": 6,
}


def parse_work_days(raw: str) -> tuple[int, ...]:
    """Parse comma-separated day indices (0=Mon..6=Sun) or short/full day names."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("UEBA_WORK_DAYS must contain at least one working day (0=Mon..6=Sun).")
    days: list[int] = []
    for part in raw.split(","):
        token = part.strip().lower()
        if not token:
            continue
        if token not in _DAY_NAME_MAP:
            raise ValueError(f"Invalid working day specifier '{part.strip()}'; expected 0..6 or Mon..Sun.")
        day_num = _DAY_NAME_MAP[token]
        if day_num not in days:
            days.append(day_num)
    if not days:
        raise ValueError("UEBA_WORK_DAYS must contain at least one working day (0=Mon..6=Sun).")
    return tuple(sorted(days))


@dataclass(frozen=True)
class WorkScheduleConfig:
    """Validated working-shift schedule configuration for off-shift behavioral analysis."""

    enabled: bool = get_bool_env("UEBA_WORK_SCHEDULE_ENABLED", True)
    timezone_name: str = os.getenv("UEBA_WORK_TIMEZONE", "UTC").strip() or "UTC"
    work_days: tuple[int, ...] = parse_work_days(os.getenv("UEBA_WORK_DAYS", "0,1,2,3,4"))
    shift_start_hour: int = get_int_env("UEBA_WORK_SHIFT_START_HOUR", 8)
    shift_start_minute: int = get_int_env("UEBA_WORK_SHIFT_START_MINUTE", 0)
    shift_end_hour: int = get_int_env("UEBA_WORK_SHIFT_END_HOUR", 19)
    shift_end_minute: int = get_int_env("UEBA_WORK_SHIFT_END_MINUTE", 0)
    exempt_service_accounts: bool = get_bool_env("UEBA_OFF_SHIFT_EXEMPT_SERVICE_ACCOUNTS", True)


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

    identity_vault: IdentityVaultConfig = IdentityVaultConfig()

    work_schedule: WorkScheduleConfig = WorkScheduleConfig()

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

def _decode_hmac_material_variants(hmac_key: str) -> set[bytes]:
    """
    Collect concrete byte representations of FEATURE_STORE_HMAC_KEY to enforce
    explicit key separation against accidental reuse (raw UTF-8 bytes, decoded
    32-byte hex/Base64 variants if applicable, and legacy v1 fixed-tag subkeys).
    This is a targeted reuse guardrail and not a comprehensive KDF check.
    """
    variants: set[bytes] = set()
    if not isinstance(hmac_key, str) or not hmac_key.strip():
        return variants
    cleaned = hmac_key.strip()
    raw_utf8 = hmac_key.encode("utf-8")
    variants.add(raw_utf8)
    variants.add(cleaned.encode("utf-8"))

    if _HEX_32B_RE.fullmatch(cleaned):
        variants.add(bytes.fromhex(cleaned))
    elif _STD_B64_RE.fullmatch(cleaned) or _URL_B64_RE.fullmatch(cleaned):
        normalized = cleaned.replace("-", "+").replace("_", "/")
        rem = len(normalized) % 4
        if rem in (2, 3) and "=" not in normalized:
            normalized += "=" * (4 - rem)
        if rem != 1:
            try:
                decoded = base64.b64decode(normalized, validate=True)
                if len(decoded) == 32:
                    variants.add(decoded)
            except Exception:
                pass

    variants.add(hashlib.sha256(b"identity-vault-enc-v1:" + raw_utf8).digest())
    variants.add(hashlib.sha256(b"identity-vault-mac-v1:" + raw_utf8).digest())
    return variants


def _is_key_coupled_to_hmac(decoded_enc_key: bytes, raw_enc_str: str, hmac_key: str) -> bool:
    """
    Enforce explicit key separation between Identity Vault encryption keys and
    FEATURE_STORE_HMAC_KEY. Rejects direct string reuse, raw/decoded HMAC byte
    reuse, and legacy v1 fixed-tag subkey reuse.

    Does not act as KDF protection or replace independent CSPRNG key generation.
    """
    if not isinstance(hmac_key, str) or not hmac_key.strip():
        return False
    if raw_enc_str and raw_enc_str.strip() == hmac_key.strip():
        return True
    return decoded_enc_key in _decode_hmac_material_variants(hmac_key)


def validate_identity_vault_config(
    require_encryption_key: Optional[bool] = None,
) -> tuple[Optional[bytes], str, dict[str, bytes]]:
    """
    Validate Identity Vault key separation, formatting, key IDs, and production readiness.
    Returns `(decoded_active_key_or_None, validated_active_key_id, parsed_previous_keys)`.
    """
    vault_cfg = settings.identity_vault
    hmac_key = settings.feature_store.hmac_key
    is_prod = settings.environment.strip().lower() == "production"
    must_require_key = (
        require_encryption_key
        if require_encryption_key is not None
        else (is_prod and vault_cfg.enabled)
    )

    active_kid = validate_key_id(
        vault_cfg.active_key_id, field_name="IDENTITY_VAULT_ACTIVE_KEY_ID"
    )
    prev_keys = parse_previous_vault_keys(
        vault_cfg.previous_keys, active_key_id=active_kid
    )
    for kid, p_bytes in prev_keys.items():
        if _is_key_coupled_to_hmac(p_bytes, "", hmac_key):
            raise ValueError(
                f"IDENTITY_VAULT_PREVIOUS_KEYS[{kid}] must be distinct from FEATURE_STORE_HMAC_KEY."
            )

    decoded_active: Optional[bytes] = None
    if vault_cfg.encryption_key:
        decoded_active = parse_aes256_key_material(
            vault_cfg.encryption_key,
            field_name="IDENTITY_VAULT_ENCRYPTION_KEY",
        )
        if _is_key_coupled_to_hmac(decoded_active, vault_cfg.encryption_key, hmac_key):
            raise ValueError(
                "IDENTITY_VAULT_ENCRYPTION_KEY must be distinct from FEATURE_STORE_HMAC_KEY."
            )
    elif must_require_key:
        raise ValueError(
            "IDENTITY_VAULT_ENCRYPTION_KEY is required in production when Identity Vault is enabled."
        )

    return decoded_active, active_kid, prev_keys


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

    validate_work_schedule_config(settings.work_schedule)
    validate_identity_vault_config()


def validate_work_schedule_config(
    schedule: Optional[WorkScheduleConfig] = None,
) -> WorkScheduleConfig:
    """Validate IANA timezone, working days, shift bounds, and overnight shifts."""
    cfg = schedule if schedule is not None else settings.work_schedule
    tz_name = str(cfg.timezone_name or "").strip()
    if not tz_name:
        raise ValueError("Work schedule timezone_name must be a non-empty IANA timezone.")
    try:
        ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"Invalid IANA timezone '{tz_name}' in work schedule configuration.") from exc

    if not cfg.work_days:
        raise ValueError("Work schedule work_days must contain at least one working day (0..6).")
    for d in cfg.work_days:
        if isinstance(d, bool) or not isinstance(d, int) or d < 0 or d > 6:
            raise ValueError(f"Invalid working day '{d}'; expected integers 0 (Mon) through 6 (Sun).")

    for label, val, hi in (
        ("shift_start_hour", cfg.shift_start_hour, 23),
        ("shift_end_hour", cfg.shift_end_hour, 23),
        ("shift_start_minute", cfg.shift_start_minute, 59),
        ("shift_end_minute", cfg.shift_end_minute, 59),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > hi:
            raise ValueError(f"Work schedule {label} must be an integer between 0 and {hi}.")

    start_mins = cfg.shift_start_hour * 60 + cfg.shift_start_minute
    end_mins = cfg.shift_end_hour * 60 + cfg.shift_end_minute
    if cfg.enabled and start_mins == end_mins:
        raise ValueError("Work schedule shift start and end times cannot be identical when enabled.")

    return cfg
