"""
UEBA-VELOX: FastAPI Application Factory.

Provides CORS, rate limiting, audit logging, RBAC authentication, and
safe error responses without exposing credentials or stack traces.
"""

from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from alerts.alert_manager import AlertManager
from alerts.incident_manager import IncidentManager
from api.middleware.security import (
    ApiAuditLogger,
    AuditMiddleware,
    RateLimitMiddleware,
    SlidingWindowRateLimiter,
    TokenAuthenticator,
)
from api.routes.v1 import build_v1_router
from api.services.analysis_runner import AnalysisRunner
from api.services.analytics_queries import AnalyticsQueryService
import config.settings as _settings_module
from config.settings import settings, validate_identity_vault_config
from detection.anomaly_explainer import AnomalyStore
from entities.identity_vault import IdentityVault


def create_app(
    analytics_db_path: Optional[Path] = None,
    checkpoint_db_path: Optional[Path] = None,
    hmac_key: Optional[str] = None,
    viewer_token: Optional[str] = None,
    analyst_token: Optional[str] = None,
    admin_token: Optional[str] = None,
    rate_limit_per_minute: Optional[int] = None,
    es_client: Optional[Any] = None,
) -> FastAPI:
    """Create and configure the UEBA-VELOX FastAPI application."""

    db_path = Path(analytics_db_path or settings.api.analytics_db_path).expanduser()
    cp_path = Path(checkpoint_db_path or settings.ingestion.checkpoint_db_path).expanduser()

    app = FastAPI(
        title="UEBA-VELOX API",
        version="1.0.0",
        description="Enterprise User and Entity Behavior Analytics Backend",
    )

    origins = [
        origin.strip()
        for origin in settings.api.cors_origins.split(",")
        if origin.strip()
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    limiter = SlidingWindowRateLimiter(
        max_requests_per_minute=(
            rate_limit_per_minute
            if rate_limit_per_minute is not None
            else settings.api.rate_limit_per_minute
        )
    )
    audit_logger = ApiAuditLogger(db_path=db_path)
    app.add_middleware(AuditMiddleware, audit_logger=audit_logger)
    app.add_middleware(RateLimitMiddleware, limiter=limiter)

    @app.exception_handler(Exception)
    async def safe_unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error."},
        )

    authenticator = TokenAuthenticator(
        viewer_token=viewer_token if viewer_token is not None else settings.api.viewer_token,
        analyst_token=analyst_token if analyst_token is not None else settings.api.analyst_token,
        admin_token=admin_token if admin_token is not None else settings.api.admin_token,
    )

    resolved_hmac = hmac_key if hmac_key is not None else settings.feature_store.hmac_key
    active_vault_key, _, _ = validate_identity_vault_config()
    identity_vault = (
        IdentityVault(
            hmac_key=resolved_hmac,
            db_path=db_path.with_name(f"{db_path.stem}_identity_vault.db"),
        )
        if (
            _settings_module.settings.identity_vault.enabled
            and active_vault_key is not None
            and isinstance(resolved_hmac, str)
            and len(resolved_hmac.encode("utf-8")) >= 32
        )
        else None
    )

    query_service = AnalyticsQueryService(
        db_path=db_path,
        checkpoint_db_path=cp_path,
        identity_vault=identity_vault,
    )
    analysis_runner = AnalysisRunner(
        analytics_db_path=db_path,
        checkpoint_db_path=cp_path,
        hmac_key=hmac_key,
        es_client=es_client,
        identity_vault=identity_vault,
    )
    anomaly_store = AnomalyStore(db_path=db_path)
    alert_manager = AlertManager(db_path=db_path)
    incident_manager = IncidentManager(db_path=db_path)

    router = build_v1_router(
        authenticator=authenticator,
        query_service=query_service,
        analysis_runner=analysis_runner,
        anomaly_store=anomaly_store,
        alert_manager=alert_manager,
        incident_manager=incident_manager,
    )
    app.include_router(router)
    app.state.analysis_runner = analysis_runner
    return app


def get_app() -> FastAPI:
    """Lazy ASGI entrypoint factory (`uvicorn api.main:get_app --factory`)."""
    return create_app()
