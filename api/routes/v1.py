"""
UEBA-VELOX: Versioned FastAPI v1 Routes.
"""

from typing import Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Path as ApiPath, Query, status

from alerts.alert_manager import AlertManager
from alerts.incident_manager import IncidentManager
from api.middleware.security import AuthenticatedPrincipal, TokenAuthenticator, make_rbac_dependency
from api.schemas.models import (
    AlertCommentRequest,
    AlertStatusLiteral,
    AlertStatusUpdateRequest,
    AnalysisRunRequest,
    IncidentStatusUpdateRequest,
    SeverityLiteral,
)
from api.services.analysis_runner import AnalysisAlreadyRunningError, AnalysisRunner, AnalysisScope
from api.services.analytics_queries import AnalyticsQueryService
from detection.anomaly_explainer import AnomalyStore
from detection.detector_registry import list_detection_checks
from extraction.aggregation_engine import fetch_finding_evidence
from extraction.source_registry import get_all_sources

ENTITY_HASH_REGEX = r"^[a-f0-9]{64}$"
ID_REGEX = r"^[A-Za-z0-9_-]{1,64}$"


QualityStatusLiteral = Literal[
    "verified_complete",
    "complete_by_origin",
    "partial",
    "legacy_unverified",
    "missing_window",
    "invalid_provenance",
    "unknown",
    "unavailable",
]


def build_v1_router(
    authenticator: TokenAuthenticator,
    query_service: AnalyticsQueryService,
    analysis_runner: AnalysisRunner,
    anomaly_store: AnomalyStore,
    alert_manager: AlertManager,
    incident_manager: IncidentManager,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["UEBA v1"])

    require_viewer = make_rbac_dependency(authenticator, "viewer")
    require_analyst = make_rbac_dependency(authenticator, "analyst")
    require_admin = make_rbac_dependency(authenticator, "admin")

    @router.get("/health")
    def health() -> dict:
        return query_service.get_health()

    @router.get("/auth/me")
    def auth_me(principal: AuthenticatedPrincipal = Depends(require_viewer)) -> dict:
        return {"actor": principal.actor, "role": principal.role}

    @router.get("/overview")
    def get_overview(principal: AuthenticatedPrincipal = Depends(require_viewer)) -> dict:
        return query_service.get_overview(
            include_labels=principal.role in {"analyst", "admin"}
        )

    @router.get("/statistics")
    def get_statistics(
        start_time: Optional[str] = Query(default=None, max_length=64),
        end_time: Optional[str] = Query(default=None, max_length=64),
        _: AuthenticatedPrincipal = Depends(require_viewer),
    ) -> dict:
        try:
            return query_service.get_statistics(start_time=start_time, end_time=end_time)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    @router.get("/sources")
    def get_sources(_: AuthenticatedPrincipal = Depends(require_viewer)) -> dict:
        checkpoints = {
            row["source_id"]: row
            for row in query_service.list_source_checkpoints()
        }
        items = []
        for sid, src in get_all_sources().items():
            cp = checkpoints.get(sid)
            items.append({
                "source_id": sid,
                "name": src.name,
                "data_stream": src.data_stream,
                "category": src.category,
                "priority": src.priority,
                "enabled": src.enabled,
                "checkpoint": cp,
            })
        return {"sources": items}

    @router.get("/entities")
    def list_entities(
        entity_type: Optional[str] = Query(default=None, max_length=32),
        coarse_type: Optional[str] = Query(default=None, max_length=32),
        min_risk_score: Optional[float] = Query(default=None, ge=0.0, le=100.0),
        search: Optional[str] = Query(default=None, max_length=64),
        sort_by: str = Query(default="risk_score", pattern=r"^(risk_score|event_count|last_seen_at)$"),
        limit: int = Query(default=100, ge=1, le=500),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        entities = query_service.list_entities(
            entity_type=entity_type,
            coarse_type=coarse_type,
            min_risk_score=min_risk_score,
            search=search,
            sort_by=sort_by,
            limit=limit,
            include_labels=True,
        )
        return {"entities": entities, "count": len(entities)}

    @router.get("/entities/{entity_id}")
    def get_entity(
        entity_id: str = ApiPath(..., pattern=ENTITY_HASH_REGEX),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        detail = query_service.get_entity_detail(entity_id, include_labels=True)
        if detail is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entity not found.")
        return detail

    @router.get("/ips")
    def list_ips(
        scope: str = Query(default="all", pattern=r"^(all|internal|external|risky)$"),
        search: Optional[str] = Query(default=None, max_length=64),
        sort_by: str = Query(default="risk_score", pattern=r"^(risk_score|failed_auth|firewall_blocked|event_count)$"),
        limit: int = Query(default=100, ge=1, le=500),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        items = query_service.list_ip_analytics(
            scope=scope,
            search=search,
            sort_by=sort_by,
            limit=limit,
            include_labels=True,
        )
        return {"ips": items, "count": len(items)}

    @router.get("/ips/{entity_id}")
    def get_ip(
        entity_id: str = ApiPath(..., pattern=ENTITY_HASH_REGEX),
        start_time: Optional[str] = Query(default=None, max_length=64),
        end_time: Optional[str] = Query(default=None, max_length=64),
        limit: int = Query(default=1000, ge=1, le=6000),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        try:
            detail = query_service.get_ip_detail(
                entity_id,
                include_labels=True,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
        if detail is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IP entity not found.")
        return detail

    @router.get("/entities/{entity_id}/timeline")
    def get_entity_timeline(
        entity_id: str = ApiPath(..., pattern=ENTITY_HASH_REGEX),
        start_time: Optional[str] = Query(default=None, max_length=64),
        end_time: Optional[str] = Query(default=None, max_length=64),
        limit: int = Query(default=100, ge=1, le=500),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        try:
            timeline = query_service.get_entity_timeline(
                entity_id, limit=limit, start_time=start_time, end_time=end_time
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
        return {
            "entity_key_hash": entity_id,
            "timeline": timeline,
        }

    @router.get("/entities/{entity_id}/features")
    def get_entity_features(
        entity_id: str = ApiPath(..., pattern=ENTITY_HASH_REGEX),
        source_id: Optional[str] = Query(default=None, max_length=64),
        window_minutes: int = Query(default=15, ge=5, le=10080),
        start_time: Optional[str] = Query(default=None, max_length=64),
        end_time: Optional[str] = Query(default=None, max_length=64),
        limit: int = Query(default=1000, ge=1, le=6000),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        try:
            windows = query_service.get_entity_features(
                entity_id,
                source_id=source_id,
                window_minutes=window_minutes,
                limit=limit,
                start_time=start_time,
                end_time=end_time,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
        return {
            "entity_key_hash": entity_id,
            "window_minutes": window_minutes,
            "windows": windows,
        }

    @router.get("/entities/{entity_id}/baseline")
    def get_entity_baseline(
        entity_id: str = ApiPath(..., pattern=ENTITY_HASH_REGEX),
        source_id: Optional[str] = Query(default=None, max_length=64),
        window_minutes: int = Query(default=15, ge=5, le=10080),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        return {
            "entity_key_hash": entity_id,
            "window_minutes": window_minutes,
            "baselines": query_service.get_entity_baseline(
                entity_id, source_id=source_id, window_minutes=window_minutes
            ),
            "peer_baselines": query_service.get_peer_baselines(
                entity_id, source_id=source_id, window_minutes=window_minutes
            ),
        }

    @router.get("/anomalies")
    def list_anomalies(
        entity_id: Optional[str] = Query(default=None, pattern=ENTITY_HASH_REGEX),
        severity: Optional[SeverityLiteral] = Query(default=None),
        detector_type: Optional[str] = Query(default=None, pattern=r"^(rule|statistical|ml)$"),
        limit: int = Query(default=100, ge=1, le=500),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        items = anomaly_store.list_anomalies(
            entity_key_hash=entity_id,
            severity=severity,
            detector_type=detector_type,
            limit=limit,
        )
        query_service._attach_labels_to_items(items, include_labels=True)
        return {"anomalies": items, "count": len(items)}

    @router.get("/anomalies/{anomaly_id}")
    def get_anomaly(
        anomaly_id: str = ApiPath(..., pattern=ID_REGEX),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        item = anomaly_store.get_anomaly(anomaly_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Anomaly not found.")
        query_service._attach_labels_to_items([item], include_labels=True)
        return item

    @router.get("/behavioral-activity")
    def list_behavioral_activity(
        category: Optional[str] = Query(default=None, max_length=64),
        anomaly_type: Optional[str] = Query(default=None, max_length=64),
        severity: Optional[SeverityLiteral] = Query(default=None),
        source_id: Optional[str] = Query(default=None, max_length=64),
        entity_type: Optional[str] = Query(default=None, max_length=32),
        user: Optional[str] = Query(default=None, max_length=128),
        ip: Optional[str] = Query(default=None, max_length=128),
        host: Optional[str] = Query(default=None, max_length=128),
        search: Optional[str] = Query(default=None, max_length=128),
        start_time: Optional[str] = Query(default=None, max_length=64),
        end_time: Optional[str] = Query(default=None, max_length=64),
        bucket_minutes: Optional[int] = Query(default=None, ge=15, le=1440),
        quality_status: Optional[QualityStatusLiteral] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=10000),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        try:
            return query_service.list_behavioral_activity(
                category=category,
                anomaly_type=anomaly_type,
                severity=severity,
                source_id=source_id,
                entity_type=entity_type,
                user=user,
                ip=ip,
                host=host,
                search=search,
                start_time=start_time,
                end_time=end_time,
                bucket_minutes=bucket_minutes,
                quality_status=quality_status,
                limit=limit,
                offset=offset,
                include_labels=True,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    @router.get("/behavioral-activity/{activity_id}")
    def get_behavioral_activity_detail(
        activity_id: str = ApiPath(..., pattern=ID_REGEX),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        detail = query_service.get_behavioral_activity_detail(
            activity_id,
            include_labels=True,
        )
        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Behavioral activity not found.",
            )
        return detail

    @router.get("/anomalies/{anomaly_id}/evidence")
    def get_anomaly_evidence(
        anomaly_id: str = ApiPath(..., pattern=ID_REGEX),
        page_size: int = Query(default=25, ge=1, le=100),
        search_after: Optional[str] = Query(default=None, max_length=512),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        item = anomaly_store.get_anomaly(anomaly_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Anomaly not found.")
        labels = query_service.resolve_labels([item["entity_key_hash"]], include_labels=True)
        label_info = labels.get(item["entity_key_hash"]) or {}
        entity_label = label_info.get("label")
        try:
            evidence = fetch_finding_evidence(
                es_client=analysis_runner.es_client,
                source_id=str(item["source_id"]),
                entity_type=str(item["entity_type"]),
                entity_label=entity_label,
                window_start=str(item["window_start"]),
                window_end=str(item["window_end"]),
                page_size=page_size,
                search_after_token=search_after,
            )
            evidence["anomaly_id"] = anomaly_id
            return evidence
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
        except Exception:
            return {
                "anomaly_id": anomaly_id,
                "evidence_status": "es_unavailable",
                "source_id": str(item["source_id"]),
                "window_start": str(item["window_start"]),
                "window_end": str(item["window_end"]),
                "timezone": "UTC",
                "page_size": page_size,
                "total_hits": 0,
                "next_search_after": None,
                "events": [],
            }

    @router.get("/alerts")
    def list_alerts(
        alert_status: Optional[AlertStatusLiteral] = Query(default=None, alias="status"),
        severity: Optional[SeverityLiteral] = Query(default=None),
        entity_id: Optional[str] = Query(default=None, pattern=ENTITY_HASH_REGEX),
        limit: int = Query(default=100, ge=1, le=500),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        items = alert_manager.list_alerts(
            status=alert_status,
            severity=severity,
            entity_key_hash=entity_id,
            limit=limit,
        )
        query_service._attach_labels_to_items(items, include_labels=True)
        return {"alerts": items, "count": len(items)}

    @router.get("/alerts/{alert_id}")
    def get_alert(
        alert_id: str = ApiPath(..., pattern=ID_REGEX),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        item = alert_manager.get_alert(alert_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
        query_service._attach_labels_to_items([item], include_labels=True)
        return item

    @router.get("/alerts/{alert_id}/related-events")
    def get_alert_related_events(
        alert_id: str = ApiPath(..., pattern=ID_REGEX),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        alert = alert_manager.get_alert(alert_id)
        if alert is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
        related_anomalies = []
        for anom_id in alert.get("related_anomaly_ids", []):
            anom = anomaly_store.get_anomaly(anom_id)
            if anom is not None:
                related_anomalies.append(anom)
        query_service._attach_labels_to_items(related_anomalies, include_labels=True)
        timeline = query_service.get_entity_timeline(alert["entity_key_hash"], limit=50)
        resolved = query_service.resolve_labels([alert["entity_key_hash"]], include_labels=True)
        label_info = resolved.get(alert["entity_key_hash"]) or {}
        payload = {
            "alert_id": alert_id,
            "entity_key_hash": alert["entity_key_hash"],
            "related_anomalies": related_anomalies,
            "related_event_refs": alert.get("related_event_refs", []),
            "entity_timeline": timeline,
        }
        if label_info.get("label"):
            payload["display_label"] = label_info["label"]
        return payload

    @router.post("/alerts/{alert_id}/status")
    def update_alert_status(
        payload: AlertStatusUpdateRequest,
        alert_id: str = ApiPath(..., pattern=ID_REGEX),
        principal: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        try:
            updated = alert_manager.update_status(
                alert_id=alert_id,
                new_status=payload.status,
                actor=principal.actor,
                comment=payload.comment,
            )
            query_service._attach_labels_to_items([updated], include_labels=True)
            return updated
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))

    @router.post("/alerts/{alert_id}/comments")
    def add_alert_comment(
        payload: AlertCommentRequest,
        alert_id: str = ApiPath(..., pattern=ID_REGEX),
        principal: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        try:
            return alert_manager.add_comment(
                alert_id=alert_id,
                author=principal.actor,
                comment=payload.comment,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))

    @router.get("/incidents")
    def list_incidents(
        incident_status: Optional[AlertStatusLiteral] = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        items = incident_manager.list_incidents(status=incident_status, limit=limit)
        query_service._attach_labels_to_items(items, include_labels=True)
        return {"incidents": items, "count": len(items)}

    @router.get("/incidents/{incident_id}")
    def get_incident(
        incident_id: str = ApiPath(..., pattern=ID_REGEX),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        item = incident_manager.get_incident(incident_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
        query_service._attach_labels_to_items([item], include_labels=True)
        return item

    @router.post("/incidents/{incident_id}/status")
    def update_incident_status(
        payload: IncidentStatusUpdateRequest,
        incident_id: str = ApiPath(..., pattern=ID_REGEX),
        principal: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        try:
            updated = incident_manager.update_incident_status(
                incident_id=incident_id,
                new_status=payload.status,
                actor=principal.actor,
                note=payload.note,
            )
            query_service._attach_labels_to_items([updated], include_labels=True)
            return updated
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))

    @router.get("/analysis/checks")
    def get_analysis_checks(_: AuthenticatedPrincipal = Depends(require_analyst)) -> dict:
        return {"checks": list_detection_checks()}

    @router.get("/analysis/stored-range")
    def get_analysis_stored_range(
        source_ids: Optional[str] = Query(default=None, max_length=500),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        parsed_ids = [s.strip() for s in source_ids.split(",") if s.strip()] if source_ids else None
        return query_service.get_stored_history_range(source_ids=parsed_ids)

    @router.post("/analysis/run", status_code=status.HTTP_202_ACCEPTED)
    def run_analysis(
        payload: AnalysisRunRequest,
        _: AuthenticatedPrincipal = Depends(require_admin),
    ) -> dict:
        scope = AnalysisScope(
            source_ids=tuple(payload.source_ids or ()),
            mode=payload.mode,
            checks=tuple(payload.checks or ()),
            lookback_days=payload.lookback_days,
            baseline_days=payload.baseline_days,
            start_time=payload.start_time,
            end_time=payload.end_time,
            batch_size=payload.batch_size,
            window_minutes=payload.window_minutes,
            slice_hours=payload.slice_hours,
            overlap_minutes=payload.overlap_minutes,
            incremental=payload.incremental,
            rescore_only=payload.rescore_only,
            query_strategy=payload.query_strategy,
            enforce_retention=payload.enforce_retention,
            baseline_replay_mode=payload.baseline_replay_mode,
        )
        try:
            return analysis_runner.start_job(scope, background=True)
        except AnalysisAlreadyRunningError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    @router.get("/analysis")
    def list_analysis_runs(
        limit: int = Query(default=20, ge=1, le=100),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        return {"runs": analysis_runner.list_jobs(limit=limit)}

    @router.get("/analysis/{analysis_id}")
    def get_analysis_run(
        analysis_id: str = ApiPath(..., pattern=ID_REGEX),
        _: AuthenticatedPrincipal = Depends(require_analyst),
    ) -> dict:
        job = analysis_runner.get_job(analysis_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")
        return job

    @router.post("/analysis/{analysis_id}/cancel")
    def cancel_analysis_run(
        analysis_id: str = ApiPath(..., pattern=ID_REGEX),
        _: AuthenticatedPrincipal = Depends(require_admin),
    ) -> dict:
        job = analysis_runner.cancel_job(analysis_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")
        return job

    return router
