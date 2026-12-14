"""
Unit, security, and API integration tests for Sprint 2 Batch 2C:
Unified Behavioral Activity API (`GET /api/v1/behavioral-activity` and
`GET /api/v1/behavioral-activity/{activity_id}`).
"""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import tempfile
import unittest
from fastapi.testclient import TestClient

from alerts.alert_manager import AlertManager
from api.main import create_app
from api.services.analytics_queries import AnalyticsQueryService
import config.settings as settings_module
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from detection.detector_registry import (
    ANOMALY_TYPE_TO_CATEGORY,
    ANOMALY_TYPE_TO_CHECK_ID,
    BEHAVIORAL_ACTIVITY_CATEGORIES,
    resolve_behavioral_category,
)
from detection.rule_engine import MITRE_ATTACK_MAP
from entities.entity_registry import EntityRegistry
from entities.identity_vault import IdentityVault
from risk.risk_scorer import EntityRiskAssessment, RiskScorer
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-batch2c-behavioral-activity-api-hmac-32b!"
TEST_VAULT_KEY_B64 = base64.b64encode(
    hashlib.sha256(b"ueba-batch2c-test-vault-key-material-v1").digest()
).decode("ascii")
VIEWER_TOK = "viewer-token-batch2c-001122334455"
ANALYST_TOK = "analyst-token-batch2c-001122334455"
ADMIN_TOK = "admin-token-batch2c-001122334455"


class _ForbiddenESClient:
    """Fails if list/detail Behavioral Activity endpoints ever touch Elasticsearch."""

    def search(self, **_kwargs):
        raise AssertionError("Behavioral Activity API must not query Elasticsearch.")


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class TestBatch2CBehavioralActivityAPI(unittest.TestCase):

    def _build_env(
        self,
        tmpdir: str,
        *,
        vault_enabled: bool = True,
        seed_data: bool = True,
    ):
        db_path = Path(tmpdir) / "analytics.db"
        cp_path = Path(tmpdir) / "checkpoints.db"
        vault_path = db_path.with_name(f"{db_path.stem}_identity_vault.db")

        fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
        reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
        anom_store = AnomalyStore(db_path)
        alert_mgr = AlertManager(db_path)
        risk_scorer = RiskScorer(db_path=db_path)
        vault: IdentityVault | None = None
        if vault_enabled:
            vault = IdentityVault(
                hmac_key=TEST_HMAC_KEY,
                db_path=vault_path,
                enabled=True,
                encryption_key=TEST_VAULT_KEY_B64,
                active_key_id="ueba-2c-k1",
            )

        seeded: dict[str, str] = {}
        if seed_data:
            alice_h = fs.hash_identifier(r"velox\alice", "entity")
            bob_h = fs.hash_identifier(r"velox\bob", "entity")
            ws_h = fs.hash_identifier("ws-fin-01", "entity")
            ip_v4_h = fs.hash_identifier("198.51.100.77", "entity")
            ip_v6_h = fs.hash_identifier("2001:db8::1", "entity")
            seeded.update({
                "alice": alice_h,
                "bob": bob_h,
                "ws": ws_h,
                "ip_v4": ip_v4_h,
                "ip_v6": ip_v6_h,
            })

            if vault is not None:
                vault.record_labels_batch([
                    (r"velox\alice", "human_user", "user", {"has_domain": True}),
                    (r"velox\bob", "privileged_account", "user", {"has_domain": True}),
                    ("ws-fin-01", "workstation", "host", {}),
                    ("198.51.100.77", "network_endpoint", "network", {"is_internal": False}),
                    ("2001:db8::1", "network_endpoint", "network", {"is_internal": False}),
                ])

            # Seed multi-classification entity_registry rows for alice to test join dedup safety
            reg.upsert_entity_snapshot_batch([
                {
                    "entity_key_hash": alice_h,
                    "entity_type": "human_user",
                    "coarse_type": "user",
                    "source_id": "sysmon_windows",
                    "first_seen_at": "2026-12-01T08:00:00+00:00",
                    "last_seen_at": "2026-12-01T12:00:00+00:00",
                    "event_count": 20,
                },
                {
                    "entity_key_hash": alice_h,
                    "entity_type": "privileged_account",
                    "coarse_type": "user",
                    "source_id": "authentication",
                    "first_seen_at": "2026-12-01T08:00:00+00:00",
                    "last_seen_at": "2026-12-01T12:00:00+00:00",
                    "event_count": 10,
                },
                {
                    "entity_key_hash": ws_h,
                    "entity_type": "workstation",
                    "coarse_type": "host",
                    "source_id": "authentication",
                    "first_seen_at": "2026-12-01T08:00:00+00:00",
                    "last_seen_at": "2026-12-01T12:00:00+00:00",
                    "event_count": 15,
                },
                {
                    "entity_key_hash": ip_v4_h,
                    "entity_type": "network_endpoint",
                    "coarse_type": "network",
                    "source_id": "authentication",
                    "first_seen_at": "2026-12-01T08:00:00+00:00",
                    "last_seen_at": "2026-12-01T12:00:00+00:00",
                    "event_count": 12,
                },
            ])

            risk_scorer._persist_assessment(
                EntityRiskAssessment(
                    entity_type="user",
                    entity_key_hash=alice_h,
                    risk_score=74.5,
                    risk_level="high",
                    confidence=0.85,
                    raw_signal_count=3,
                    deduplicated_signal_count=3,
                    distinct_sources=("sysmon_windows", "authentication"),
                    contributing_anomaly_ids=(),
                    score_breakdown={"base_score": 68.5, "cross_source_bonus": 6.0},
                    assessed_at="2026-12-01T12:05:00+00:00",
                )
            )

            # Seed behavioral windows with completeness metadata
            fs.upsert_aggregation_windows(
                source_id="sysmon_windows",
                window_minutes=15,
                rows=[{
                    "entity_type": "user",
                    "entity_key_hash": alice_h,
                    "window_start": "2026-12-01T10:00:00+00:00",
                    "window_end": "2026-12-01T10:15:00+00:00",
                    "event_count": 9,
                    "counters": {"process_events": 9, "discovery_command_executions": 4},
                    "distinct_counts": {"unique_processes": 5, "unique_discovery_categories": 2},
                    "completeness": {
                        "overall": "incomplete",
                        "slice_partial": False,
                        "dimensions": {
                            "unique_parent_child_chains": {
                                "status": "truncated",
                                "sub_aggregation": "peer_parent_child.parents",
                            }
                        },
                    },
                }],
            )

            findings = [
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type="new_process_execution",
                    source_id="sysmon_windows",
                    entity_type="user",
                    entity_key_hash=alice_h,
                    window_start="2026-12-01T10:00:00+00:00",
                    window_end="2026-12-01T10:15:00+00:00",
                    score=0.66,
                    confidence=0.72,
                    reason="First-seen process execution observed (2 novel processes).",
                    feature_deviations={"novel_processes": {"observed": 2.0, "prior_distinct_processes": 5.0}},
                    baseline_comparison={"mitre_attack": MITRE_ATTACK_MAP["new_process_execution"]},
                    detected_at="2026-12-01T10:16:00+00:00",
                ),
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type="new_host_access",
                    source_id="authentication",
                    entity_type="user",
                    entity_key_hash=bob_h,
                    window_start="2026-12-01T10:15:00Z",
                    window_end="2026-12-01T10:30:00Z",
                    score=0.72,
                    confidence=0.68,
                    reason="User accessed 1 previously unseen host.",
                    feature_deviations={"novel_hosts": {"observed": 1.0, "prior_distinct_hosts": 4.0}},
                    baseline_comparison={"mitre_attack": MITRE_ATTACK_MAP["new_host_access"]},
                    detected_at="2026-12-01T10:31:00+00:00",
                ),
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type="newly_discovered_host",
                    source_id="authentication",
                    entity_type="host",
                    entity_key_hash=ws_h,
                    window_start="2026-12-01T10:30:00+00:00",
                    window_end="2026-12-01T10:45:00+00:00",
                    score=0.52,
                    confidence=0.65,
                    reason="Newly discovered host after organizational history.",
                    feature_deviations={"newly_discovered_host": {"observed": 1.0}},
                    baseline_comparison={"mitre_attack": MITRE_ATTACK_MAP["newly_discovered_host"]},
                    detected_at="2026-12-01T10:46:00+00:00",
                ),
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type="off_shift_activity",
                    source_id="authentication",
                    entity_type="user",
                    entity_key_hash=alice_h,
                    window_start="2026-12-01T02:00:00+00:00",
                    window_end="2026-12-01T02:15:00+00:00",
                    score=0.55,
                    confidence=0.60,
                    reason="User activity outside expected working schedule.",
                    feature_deviations={"off_shift": {"observed": 1.0}},
                    baseline_comparison={"off_shift_basis": "configured_schedule_and_temporal", "mitre_attack": MITRE_ATTACK_MAP["off_shift_activity"]},
                    detected_at="2026-12-01T02:16:00+00:00",
                ),
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type="failed_then_success_authentication",
                    source_id="authentication",
                    entity_type="network",
                    entity_key_hash=ip_v4_h,
                    window_start="2026-12-01T11:00:00+00:00",
                    window_end="2026-12-01T11:15:00+00:00",
                    score=0.81,
                    confidence=0.78,
                    reason="Successful authentication following failed attempts.",
                    feature_deviations={"failed_attempts": {"observed": 5.0}},
                    baseline_comparison={"mitre_attack": MITRE_ATTACK_MAP["failed_then_success_authentication"]},
                    detected_at="2026-12-01T11:16:00+00:00",
                ),
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type="ip_network_scanning",
                    source_id="firewall",
                    entity_type="network",
                    entity_key_hash=ip_v6_h,
                    window_start="2026-12-01T11:15:00+00:00",
                    window_end="2026-12-01T11:30:00+00:00",
                    score=0.63,
                    confidence=0.70,
                    reason="IP probed unusual destination ports.",
                    feature_deviations={"unique_destination_ports": {"observed": 14.0}},
                    baseline_comparison={"mitre_attack": MITRE_ATTACK_MAP["ip_network_scanning"]},
                    detected_at="2026-12-01T11:31:00+00:00",
                ),
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type="endpoint_reconnaissance_command",
                    source_id="sysmon_windows",
                    entity_type="user",
                    entity_key_hash=alice_h,
                    window_start="2026-12-01T10:00:00+00:00",
                    window_end="2026-12-01T10:15:00+00:00",
                    score=0.88,
                    confidence=0.58,
                    reason="Endpoint discovery command indicators (4 executions across 2 categories).",
                    feature_deviations={"discovery_command_executions": {"observed": 4.0}},
                    baseline_comparison={
                        "mitre_attack": MITRE_ATTACK_MAP["endpoint_reconnaissance_command"],
                        "aggregation_completeness": {"status": "truncated", "impacted_dimension": "discovery_commands"},
                    },
                    detected_at="2026-12-01T10:17:00+00:00",
                ),
                # Non-behavioral anomaly types MUST NOT pollute /api/v1/behavioral-activity
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type="firewall_event_burst",
                    source_id="firewall",
                    entity_type="network",
                    entity_key_hash=ip_v4_h,
                    window_start="2026-12-01T11:00:00+00:00",
                    window_end="2026-12-01T11:15:00+00:00",
                    score=0.70,
                    confidence=0.65,
                    reason="Firewall event burst.",
                    feature_deviations={"ip_events": {"observed": 500.0}},
                    baseline_comparison={},
                    detected_at="2026-12-01T11:17:00+00:00",
                ),
            ]
            anom_store.save_findings(findings)
            # Duplicate replay of exact same findings MUST NOT increase count (finding_key upsert)
            anom_store.save_findings(findings)
            seeded["recon_id"] = findings[6].anomaly_id
            seeded["burst_id"] = findings[7].anomaly_id

            alert_mgr.create_or_update_alert(
                title="Reconnaissance activity detected",
                alert_type="endpoint_reconnaissance_command",
                entity_type="user",
                entity_key_hash=alice_h,
                severity="high",
                risk_score=74.5,
                confidence=0.80,
                first_seen_at="2026-12-01T10:00:00+00:00",
                last_seen_at="2026-12-01T10:15:00+00:00",
                reasons=["Endpoint reconnaissance command"],
                related_anomaly_ids=[findings[6].anomaly_id],
                related_event_refs=[{"source_id": "sysmon_windows", "window_start": "2026-12-01T10:00:00+00:00"}],
                dedup_key=f"dedup-2c-{alice_h}",
            )

        return db_path, cp_path, seeded, vault

    def _create_test_client(self, db_path: Path, cp_path: Path, *, vault_enabled: bool = True) -> TestClient:
        orig_vault = settings_module.settings.identity_vault
        new_vault = type(orig_vault)(
            enabled=vault_enabled,
            encryption_key=TEST_VAULT_KEY_B64 if vault_enabled else None,
            active_key_id="ueba-2c-k1",
            previous_keys="",
            allow_legacy_v1=False,
        )
        object.__setattr__(settings_module.settings, "identity_vault", new_vault)
        try:
            app = create_app(
                analytics_db_path=db_path,
                checkpoint_db_path=cp_path,
                hmac_key=TEST_HMAC_KEY,
                viewer_token=VIEWER_TOK,
                analyst_token=ANALYST_TOK,
                admin_token=ADMIN_TOK,
                es_client=_ForbiddenESClient(),
            )
        finally:
            object.__setattr__(settings_module.settings, "identity_vault", orig_vault)
        return TestClient(app)

    def test_01_all_five_category_mappings_and_registry_integrity(self):
        self.assertEqual(
            set(BEHAVIORAL_ACTIVITY_CATEGORIES.keys()),
            {
                "new_process_execution",
                "new_host_access",
                "off_shift_activity",
                "failed_authentication",
                "reconnaissance_discovery",
            },
        )
        seen_types: set[str] = set()
        for cat_id, spec in BEHAVIORAL_ACTIVITY_CATEGORIES.items():
            for atype in spec["anomaly_types"]:
                self.assertNotIn(atype, seen_types, f"Duplicate category mapping for {atype}")
                seen_types.add(atype)
                self.assertIn(atype, ANOMALY_TYPE_TO_CHECK_ID)
                self.assertIn(atype, MITRE_ATTACK_MAP)
                self.assertEqual(ANOMALY_TYPE_TO_CATEGORY[atype], cat_id)
        self.assertEqual(resolve_behavioral_category("New Process Execution"), "new_process_execution")
        self.assertEqual(resolve_behavioral_category("Reconnaissance / Discovery"), "reconnaissance_discovery")
        with self.assertRaises(ValueError):
            resolve_behavioral_category("nonexistent_category")

    def test_02_to_06_filtering_search_utc_boundaries_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, seeded, _ = self._build_env(tmp, vault_enabled=True, seed_data=True)
            client = self._create_test_client(db_path, cp_path, vault_enabled=True)

            # Unfiltered excludes non-behavioral firewall_event_burst -> exact 7 behavioral activities
            resp = client.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK))
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertEqual(body["total"], 7)
            self.assertEqual(body["count"], 7)
            self.assertNotIn("firewall_event_burst", {a["anomaly_type"] for a in body["activities"]})
            self.assertEqual(
                sum(v["count"] for v in body["summaries"]["by_category"].values()),
                body["total"],
            )

            # Category filter (by label AND by key)
            r_cat = client.get("/api/v1/behavioral-activity?category=Reconnaissance+%2F+Discovery", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_cat.status_code, 200)
            self.assertEqual(r_cat.json()["total"], 2)
            self.assertEqual(
                {a["anomaly_type"] for a in r_cat.json()["activities"]},
                {"endpoint_reconnaissance_command", "ip_network_scanning"},
            )

            # Anomaly type filter
            r_at = client.get("/api/v1/behavioral-activity?anomaly_type=new_host_access", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_at.status_code, 200)
            self.assertEqual(r_at.json()["total"], 1)
            self.assertEqual(r_at.json()["activities"][0]["display_label"], r"velox\bob")

            # Intersecting mismatched category + anomaly_type returns empty cleanly
            r_mismatch = client.get(
                "/api/v1/behavioral-activity?category=off_shift_activity&anomaly_type=new_host_access",
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_mismatch.status_code, 200)
            self.assertEqual(r_mismatch.json()["total"], 0)

            # UTC half-open [start_time, end_time) with +05:30 offset and Z normalization
            # 10:15 UTC == 15:45+05:30; 11:00 UTC == 16:30+05:30 -> matches 10:15 (Z) & 10:30, excludes 11:00!
            r_utc = client.get(
                "/api/v1/behavioral-activity",
                params={"start_time": "2026-12-01T15:45:00+05:30", "end_time": "2026-12-01T16:30:00+05:30"},
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_utc.status_code, 200)
            self.assertEqual(
                {a["anomaly_type"] for a in r_utc.json()["activities"]},
                {"new_host_access", "newly_discovered_host"},
            )

            # User, IP (IPv4 + non-canonical IPv6), Host filtering
            r_user = client.get("/api/v1/behavioral-activity", params={"user": "alice"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_user.status_code, 200)
            self.assertEqual(r_user.json()["total"], 3)
            self.assertTrue(all(a["entity_key_hash"] == seeded["alice"] for a in r_user.json()["activities"]))

            r_ipv4 = client.get("/api/v1/behavioral-activity", params={"ip": "198.51.100.77"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_ipv4.status_code, 200)
            self.assertEqual(r_ipv4.json()["total"], 1)
            self.assertEqual(r_ipv4.json()["activities"][0]["anomaly_type"], "failed_then_success_authentication")

            r_ipv6 = client.get("/api/v1/behavioral-activity", params={"ip": "2001:0db8::1"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_ipv6.status_code, 200)
            self.assertEqual(r_ipv6.json()["total"], 1)
            self.assertEqual(r_ipv6.json()["activities"][0]["anomaly_type"], "ip_network_scanning")

            r_host = client.get("/api/v1/behavioral-activity", params={"host": "ws-fin-01"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_host.status_code, 200)
            self.assertEqual(r_host.json()["total"], 1)
            self.assertEqual(r_host.json()["activities"][0]["anomaly_type"], "newly_discovered_host")

            # Severity & source_id & entity_type filtering
            r_sev = client.get("/api/v1/behavioral-activity?severity=critical", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_sev.status_code, 200)
            self.assertEqual(r_sev.json()["total"], 1)
            self.assertEqual(r_sev.json()["activities"][0]["anomaly_type"], "endpoint_reconnaissance_command")

            r_src = client.get("/api/v1/behavioral-activity?source_id=sysmon_windows&entity_type=user", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_src.status_code, 200)
            self.assertEqual(r_src.json()["total"], 2)

            # Search across decrypted label, hash prefix, and anomaly_type
            r_search_lbl = client.get("/api/v1/behavioral-activity", params={"search": "bob"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_search_lbl.json()["total"], 1)
            r_search_hash = client.get("/api/v1/behavioral-activity", params={"search": seeded["ws"][:16]}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_search_hash.json()["total"], 1)

    def test_07_and_08_pagination_and_full_matching_category_summaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, _, _ = self._build_env(tmp, vault_enabled=True, seed_data=False)
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            anom_store = AnomalyStore(db_path)
            u_hash = fs.hash_identifier("pag_user", "entity")
            t0 = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
            batch = []
            # 65 items: 30 new_process_execution (medium), 20 off_shift_activity (medium), 15 failed_then_success_authentication (high)
            types_pool = (
                [("new_process_execution", 0.55)] * 30
                + [("off_shift_activity", 0.50)] * 20
                + [("failed_then_success_authentication", 0.78)] * 15
            )
            for idx, (atype, score) in enumerate(types_pool):
                ws = t0 + timedelta(minutes=15 * idx)
                we = ws + timedelta(minutes=15)
                batch.append(
                    AnomalyFinding.create(
                        detector_type="rule",
                        anomaly_type=atype,
                        source_id="sysmon_windows" if atype == "new_process_execution" else "authentication",
                        entity_type="user",
                        entity_key_hash=u_hash,
                        window_start=ws.isoformat(),
                        window_end=we.isoformat(),
                        score=score,
                        confidence=0.70,
                        reason=f"Signal {idx}",
                        detected_at=(we + timedelta(minutes=1)).isoformat(),
                    )
                )
            anom_store.save_findings(batch)
            client = self._create_test_client(db_path, cp_path, vault_enabled=True)

            # Default page limit=50
            p1 = client.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK)).json()
            self.assertEqual(p1["total"], 65)
            self.assertEqual(p1["limit"], 50)
            self.assertEqual(p1["offset"], 0)
            self.assertEqual(p1["count"], 50)
            self.assertTrue(p1["has_more"])
            # Summaries cover ALL 65 matching records, NOT just page 1 (50)
            self.assertEqual(p1["summaries"]["total_matching"], 65)
            self.assertEqual(p1["summaries"]["by_category"]["new_process_execution"]["count"], 30)
            self.assertEqual(p1["summaries"]["by_category"]["off_shift_activity"]["count"], 20)
            self.assertEqual(p1["summaries"]["by_category"]["failed_authentication"]["count"], 15)
            self.assertEqual(p1["summaries"]["by_severity"]["high"], 15)
            self.assertEqual(p1["summaries"]["by_severity"]["medium"], 50)

            p2 = client.get("/api/v1/behavioral-activity?limit=50&offset=50", headers=_auth(ANALYST_TOK)).json()
            self.assertEqual(p2["count"], 15)
            self.assertEqual(p2["total"], 65)
            self.assertFalse(p2["has_more"])
            self.assertEqual(p2["summaries"], p1["summaries"])
            ids_p1 = {a["anomaly_id"] for a in p1["activities"]}
            ids_p2 = {a["anomaly_id"] for a in p2["activities"]}
            self.assertEqual(len(ids_p1 & ids_p2), 0)

    def test_09_activity_investigation_detail_and_missing_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, seeded, _ = self._build_env(tmp, vault_enabled=True, seed_data=True)
            client = self._create_test_client(db_path, cp_path, vault_enabled=True)

            r = client.get(f"/api/v1/behavioral-activity/{seeded['recon_id']}", headers=_auth(ADMIN_TOK))
            self.assertEqual(r.status_code, 200)
            detail = r.json()
            self.assertEqual(detail["anomaly_id"], seeded["recon_id"])
            self.assertEqual(detail["category"], "reconnaissance_discovery")
            self.assertEqual(detail["category_label"], "Reconnaissance / Discovery")
            self.assertEqual(detail["display_label"], r"velox\alice")
            self.assertEqual(detail["mitre_attack"]["technique_id"], "T1087")
            self.assertEqual(detail["aggregation_completeness"]["overall"], "incomplete")
            self.assertEqual(detail["aggregation_completeness"]["rule_context"]["status"], "truncated")
            self.assertEqual(detail["window_summary"]["counters"]["discovery_command_executions"], 4)
            self.assertEqual(detail["window_summary"]["distinct_counts"]["unique_processes"], 5)
            self.assertEqual(detail["entity_context"]["risk_score"], 74.5)
            self.assertEqual(len(detail["related_alerts"]), 1)

            # Unknown ID or non-behavioral anomaly ID -> 404
            self.assertEqual(client.get("/api/v1/behavioral-activity/nonexistent_id", headers=_auth(ANALYST_TOK)).status_code, 404)
            self.assertEqual(client.get(f"/api/v1/behavioral-activity/{seeded['burst_id']}", headers=_auth(ANALYST_TOK)).status_code, 404)

    def test_10_to_12_rbac_and_identity_vault_label_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, seeded, _ = self._build_env(tmp, vault_enabled=True, seed_data=True)
            client = self._create_test_client(db_path, cp_path, vault_enabled=True)

            # Unauthenticated -> 401
            self.assertEqual(client.get("/api/v1/behavioral-activity").status_code, 401)
            self.assertEqual(client.get(f"/api/v1/behavioral-activity/{seeded['recon_id']}").status_code, 401)

            # Viewer -> 403 (denied entity-attributed behavioral investigation)
            r_v_list = client.get("/api/v1/behavioral-activity", headers=_auth(VIEWER_TOK))
            self.assertEqual(r_v_list.status_code, 403)
            self.assertNotIn("alice", r_v_list.text)
            r_v_det = client.get(f"/api/v1/behavioral-activity/{seeded['recon_id']}", headers=_auth(VIEWER_TOK))
            self.assertEqual(r_v_det.status_code, 403)
            self.assertNotIn("alice", r_v_det.text)

            # Analyst & Admin -> 200 with display labels
            self.assertEqual(client.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK)).status_code, 200)
            self.assertEqual(client.get("/api/v1/behavioral-activity", headers=_auth(ADMIN_TOK)).status_code, 200)

            # Direct service-level include_labels=False never attaches display_label
            svc = AnalyticsQueryService(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            unlabeled = svc.list_behavioral_activity(include_labels=False)
            self.assertTrue(all("display_label" not in a for a in unlabeled["activities"]))

        # Disabled Identity Vault: endpoints work cleanly without exposing display labels or secrets; exact user hash filter works
        with tempfile.TemporaryDirectory() as tmp_nv:
            db_nv, cp_nv, seeded_nv, _ = self._build_env(tmp_nv, vault_enabled=False, seed_data=True)
            client_nv = self._create_test_client(db_nv, cp_nv, vault_enabled=False)
            r_nv = client_nv.get("/api/v1/behavioral-activity", params={"user": r"velox\alice"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_nv.status_code, 200)
            body_nv = r_nv.json()
            self.assertEqual(body_nv["total"], 3)
            self.assertTrue(all("display_label" not in a for a in body_nv["activities"]))
            self.assertNotIn(TEST_VAULT_KEY_B64, r_nv.text)
            r_nv_det = client_nv.get(f"/api/v1/behavioral-activity/{seeded_nv['recon_id']}", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_nv_det.status_code, 200)
            self.assertNotIn("display_label", r_nv_det.json())

    def test_13_to_17_invalid_params_empty_sqli_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_empty, cp_empty, _, _ = self._build_env(tmp, vault_enabled=True, seed_data=False)
            c_empty = self._create_test_client(db_empty, cp_empty, vault_enabled=True)
            r_e = c_empty.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_e.status_code, 200)
            self.assertEqual(r_e.json()["total"], 0)
            self.assertEqual(r_e.json()["activities"], [])
            self.assertFalse(r_e.json()["has_more"])

        with tempfile.TemporaryDirectory() as tmp2:
            db_path, cp_path, _, _ = self._build_env(tmp2, vault_enabled=True, seed_data=True)
            client = self._create_test_client(db_path, cp_path, vault_enabled=True)

            # Invalid parameters -> 400 / 422
            for bad_qs in (
                "category=bogus_cat",
                "anomaly_type=bogus_type",
                "source_id=bogus_src",
                "entity_type=bogus_ent",
                "start_time=not-a-timestamp",
                "start_time=2026-12-02T00:00:00Z&end_time=2026-12-01T00:00:00Z",
                "start_time=2026-12-01T00:00:00Z&end_time=2026-12-01T00:00:00Z",
            ):
                r_bad = client.get(f"/api/v1/behavioral-activity?{bad_qs}", headers=_auth(ANALYST_TOK))
                self.assertEqual(r_bad.status_code, 400, f"Expected 400 for {bad_qs}, got {r_bad.status_code}")

            for bad_422 in (
                "severity=extreme",
                "limit=0",
                "limit=201",
                "offset=-1",
                "offset=10001",
            ):
                r_bad2 = client.get(f"/api/v1/behavioral-activity?{bad_422}", headers=_auth(ANALYST_TOK))
                self.assertEqual(r_bad2.status_code, 422, f"Expected 422 for {bad_422}, got {r_bad2.status_code}")

            # SQL injection resistance across free-text & validated inputs
            for sqli in ("' OR '1'='1", "'; DROP TABLE anomalies; --", "%' UNION SELECT 1--"):
                r_sqli = client.get("/api/v1/behavioral-activity", params={"search": sqli, "user": sqli}, headers=_auth(ANALYST_TOK))
                self.assertEqual(r_sqli.status_code, 200)
                self.assertEqual(r_sqli.json()["total"], 0)
                r_bad_cat = client.get("/api/v1/behavioral-activity", params={"category": sqli}, headers=_auth(ANALYST_TOK))
                self.assertEqual(r_bad_cat.status_code, 400)

            # Verify anomalies table still intact after SQLi attempts and no secret material in payload
            r_ok = client.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_ok.status_code, 200)
            self.assertEqual(r_ok.json()["total"], 7)
            self.assertNotIn(TEST_HMAC_KEY, r_ok.text)
            self.assertNotIn(TEST_VAULT_KEY_B64, r_ok.text)

    def test_18_like_wildcard_and_escape_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, seeded, _ = self._build_env(tmp, vault_enabled=True, seed_data=True)
            client = self._create_test_client(db_path, cp_path, vault_enabled=True)

            # 1. Ordinary substring search still matches expected behavioral records
            r_sub = client.get("/api/v1/behavioral-activity", params={"search": "reconnaissance"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_sub.status_code, 200)
            self.assertEqual(r_sub.json()["total"], 1)
            self.assertEqual(r_sub.json()["activities"][0]["anomaly_type"], "endpoint_reconnaissance_command")

            # 2. Literal '%' must NOT act as a wildcard matching all records
            r_pct = client.get("/api/v1/behavioral-activity", params={"search": "%"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_pct.status_code, 200)
            self.assertEqual(r_pct.json()["total"], 0)

            r_pct_mid = client.get("/api/v1/behavioral-activity", params={"search": "sysmon%windows"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_pct_mid.status_code, 200)
            self.assertEqual(r_pct_mid.json()["total"], 0)

            # 3. Literal '_' must match literally (not as single-char wildcard)
            r_under_exact = client.get("/api/v1/behavioral-activity", params={"search": "sysmon_windows"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_under_exact.status_code, 200)
            self.assertGreater(r_under_exact.json()["total"], 0)

            r_under_wild = client.get("/api/v1/behavioral-activity", params={"search": "________________"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_under_wild.status_code, 200)
            self.assertEqual(r_under_wild.json()["total"], 0)

            r_under_sub = client.get("/api/v1/behavioral-activity", params={"search": "new_host"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_under_sub.status_code, 200)
            self.assertEqual(r_under_sub.json()["total"], 1)
            self.assertEqual(r_under_sub.json()["activities"][0]["anomaly_type"], "new_host_access")

            # 4. Literal backslash and combined special characters must not act as wildcards
            # Single '\' matches the 4 IdentityVault labels containing '\' (velox\alice=3, CORP\bob=1)
            r_bs_vault = client.get("/api/v1/behavioral-activity", params={"search": "\\"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_bs_vault.status_code, 200)
            self.assertEqual(r_bs_vault.json()["total"], 4)

            for special in ("\\\\", r"\%", r"\_", r"%_\\", "'; DROP TABLE anomalies; --%"):
                r_sp = client.get("/api/v1/behavioral-activity", params={"search": special}, headers=_auth(ANALYST_TOK))
                self.assertEqual(r_sp.status_code, 200)
                self.assertEqual(r_sp.json()["total"], 0, f"Expected 0 matches for literal search {special!r}")

            # With IdentityVault disabled, single '\' in SQL LIKE must match 0 records (not treated as escape)
            with tempfile.TemporaryDirectory() as tmp_nv:
                db_nv, cp_nv, _, _ = self._build_env(tmp_nv, vault_enabled=False, seed_data=True)
                client_nv = self._create_test_client(db_nv, cp_nv, vault_enabled=False)
                r_bs_nv = client_nv.get("/api/v1/behavioral-activity", params={"search": "\\"}, headers=_auth(ANALYST_TOK))
                self.assertEqual(r_bs_nv.status_code, 200)
                self.assertEqual(r_bs_nv.json()["total"], 0)

            # 5. Backslash-containing username search still resolves via IdentityVault + HMAC
            r_user = client.get("/api/v1/behavioral-activity", params={"search": r"velox\alice"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_user.status_code, 200)
            self.assertEqual(r_user.json()["total"], 3)

            # 6. Direct 64-character hex entity hash search remains functional
            r_hash = client.get("/api/v1/behavioral-activity", params={"search": seeded["alice"]}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_hash.status_code, 200)
            self.assertEqual(r_hash.json()["total"], 3)

    def test_19_timeline_aggregation_accuracy_and_empty_intervals(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, _, _ = self._build_env(tmp, vault_enabled=True, seed_data=True)
            client = self._create_test_client(db_path, cp_path, vault_enabled=True)

            # Bounded 12-hour window with 60-minute buckets; pagination limit=2 must NOT truncate timeline
            r_tl = client.get(
                "/api/v1/behavioral-activity",
                params={
                    "start_time": "2026-12-01T02:00:00Z",
                    "end_time": "2026-12-01T14:00:00Z",
                    "bucket_minutes": 60,
                    "limit": 2,
                    "offset": 0,
                },
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_tl.status_code, 200)
            body = r_tl.json()
            self.assertEqual(body["total"], 7)
            self.assertEqual(len(body["activities"]), 2)
            self.assertEqual(body["timeline_bucket_minutes"], 60)
            timeline = body["timeline"]
            self.assertEqual(len(timeline), 12)
            self.assertEqual(sum(pt["total"] for pt in timeline), 7)

            # Empty intervals (08:00 and 12:00, 13:00) have exact 0 counts
            by_start = {pt["bucket_start"]: pt for pt in timeline}
            self.assertEqual(by_start["2026-12-01T02:00:00+00:00"]["total"], 1)
            self.assertEqual(by_start["2026-12-01T08:00:00+00:00"]["total"], 0)
            self.assertEqual(by_start["2026-12-01T12:00:00+00:00"]["total"], 0)
            self.assertEqual(by_start["2026-12-01T10:00:00+00:00"]["critical"], 1)

            # Filter synchronization: severity=critical reduces timeline sum to 1
            r_crit = client.get(
                "/api/v1/behavioral-activity",
                params={
                    "start_time": "2026-12-01T02:00:00Z",
                    "end_time": "2026-12-01T14:00:00Z",
                    "bucket_minutes": 60,
                    "severity": "critical",
                },
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_crit.status_code, 200)
            self.assertEqual(sum(pt["total"] for pt in r_crit.json()["timeline"]), 1)

            # Empty dataset returns empty timeline
            r_empty = client.get(
                "/api/v1/behavioral-activity",
                params={
                    "start_time": "2026-12-05T00:00:00Z",
                    "end_time": "2026-12-06T00:00:00Z",
                },
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_empty.status_code, 200)
            self.assertEqual(r_empty.json()["timeline"], [])

            # Invalid bucket_minutes rejected
            r_bad_b = client.get(
                "/api/v1/behavioral-activity",
                params={"bucket_minutes": 45},
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_bad_b.status_code, 400)

    def test_20_combined_filters_large_dataset_and_polling_pagination(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, seeded, _ = self._build_env(tmp, vault_enabled=True, seed_data=True)
            anom_store = AnomalyStore(db_path)
            base_dt = datetime(2026, 12, 2, 0, 0, tzinfo=timezone.utc)

            # Seed 260 additional behavioral findings across 10 days (> 250 items, > 10 pages)
            bulk_findings = []
            for idx in range(260):
                wstart = base_dt + timedelta(hours=idx)
                wend = wstart + timedelta(minutes=15)
                if idx % 3 == 0:
                    atype = "repeated_failed_authentication"
                    src = "authentication"
                    score = 0.88 if idx % 6 == 0 else 0.74
                elif idx % 3 == 1:
                    atype = "unusual_login_hour"
                    src = "authentication"
                    score = 0.55
                else:
                    atype = "new_host_access"
                    src = "sysmon_windows"
                    score = 0.72
                bulk_findings.append(
                    AnomalyFinding.create(
                        detector_type="rule",
                        anomaly_type=atype,
                        source_id=src,
                        entity_type="user",
                        entity_key_hash=seeded["alice"],
                        window_start=wstart.isoformat(),
                        window_end=wend.isoformat(),
                        score=score,
                        confidence=0.80,
                        reason=f"Bulk behavioral event #{idx}",
                        feature_deviations={"count": {"observed": float(idx + 1)}},
                        baseline_comparison={},
                        detected_at=(wend + timedelta(minutes=1)).isoformat(),
                    )
                )
            anom_store.save_findings(bulk_findings)
            client = self._create_test_client(db_path, cp_path, vault_enabled=True)

            # 1. Large dataset: verify chart timeline totals match backend summaries
            r_all = client.get(
                "/api/v1/behavioral-activity",
                params={"limit": 25, "offset": 0},
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_all.status_code, 200)
            b_all = r_all.json()
            self.assertEqual(b_all["total"], 267)  # 7 seeded + 260 bulk
            self.assertEqual(len(b_all["activities"]), 25)
            self.assertTrue(b_all["has_more"])
            cat_sum = sum(v["count"] for v in b_all["summaries"]["by_category"].values())
            sev_sum = sum(b_all["summaries"]["by_severity"].values())
            tl_sum = sum(pt["total"] for pt in b_all["timeline"])
            self.assertEqual(cat_sum, 267)
            self.assertEqual(sev_sum, 267)
            self.assertEqual(tl_sum, 267)

            # 2. Combined category + severity filter synchronization
            r_comb = client.get(
                "/api/v1/behavioral-activity",
                params={"category": "failed_authentication", "severity": "critical", "limit": 50, "offset": 0},
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_comb.status_code, 200)
            b_comb = r_comb.json()
            self.assertGreater(b_comb["total"], 0)
            self.assertTrue(all(a["category"] == "failed_authentication" and a["severity"] == "critical" for a in b_comb["activities"]))
            self.assertEqual(sum(pt["critical"] for pt in b_comb["timeline"]), b_comb["total"])
            self.assertEqual(sum(pt["total"] for pt in b_comb["timeline"]), b_comb["total"])

            # 3. Pagination when new findings arrive during polling: no duplicate IDs across pages
            r_p1 = client.get("/api/v1/behavioral-activity", params={"limit": 25, "offset": 0}, headers=_auth(ANALYST_TOK))
            ids_p1 = [a["anomaly_id"] for a in r_p1.json()["activities"]]

            # New finding arrives (latest window_start)
            new_start = base_dt + timedelta(hours=300)
            anom_store.save_findings([
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type="ip_network_scanning",
                    source_id="firewall",
                    entity_type="network",
                    entity_key_hash=seeded["ip_v4"],
                    window_start=new_start.isoformat(),
                    window_end=(new_start + timedelta(minutes=15)).isoformat(),
                    score=0.91,
                    confidence=0.90,
                    reason="New arrival during polling.",
                    feature_deviations={"unique_destination_ports": {"observed": 20.0}},
                    baseline_comparison={},
                    detected_at=(new_start + timedelta(minutes=16)).isoformat(),
                )
            ])
            r_p1_after = client.get("/api/v1/behavioral-activity", params={"limit": 25, "offset": 0}, headers=_auth(ANALYST_TOK))
            r_p2_after = client.get("/api/v1/behavioral-activity", params={"limit": 25, "offset": 25}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_p1_after.json()["total"], 268)
            ids_p1_after = [a["anomaly_id"] for a in r_p1_after.json()["activities"]]
            ids_p2_after = [a["anomaly_id"] for a in r_p2_after.json()["activities"]]
            self.assertEqual(len(set(ids_p1_after) & set(ids_p2_after)), 0)
            self.assertNotEqual(ids_p1_after[0], ids_p1[0])
            self.assertEqual(r_p1_after.json()["activities"][0]["anomaly_type"], "ip_network_scanning")


if __name__ == "__main__":
    unittest.main()
