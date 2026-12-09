"""
Unit tests for expanded AuthenticationFeatureExtractor and new modular
Network, Firewall, DNS, File, and Endpoint behavioral extractors.
Runs strictly offline with temporary SQLite databases.
"""

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from features.authentication import AuthenticationFeatureExtractor
from features.dns import DNSFeatureExtractor
from features.endpoint import EndpointFeatureExtractor
from features.file_access import FileFeatureExtractor
from features.firewall import FirewallFeatureExtractor
from features.network import NetworkFeatureExtractor
from normalization.ecs_mapper import NormalizedEvent
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-velox-stage3-test-hmac-key-32bytes!"


class TestExpandedAuthenticationExtractor(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.fs = FeatureStore(
            db_path=Path(self.tmpdir.name) / "auth.db",
            hmac_key=TEST_HMAC_KEY,
        )
        self.ext = AuthenticationFeatureExtractor("authentication", feature_store=self.fs)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_kerberos_explicit_privileged_and_ntlm_events(self):
        hits = [
            {
                "_id": "k1",
                "_source": {
                    "@timestamp": "2026-12-01T10:00:00Z",
                    "event": {"code": "4648", "outcome": "success"},
                    "host": {"name": "WS-01"},
                    "winlog": {"event_data": {"TargetUserName": "alice", "TargetDomainName": "VELOX"}},
                },
            },
            {
                "_id": "k2",
                "_source": {
                    "@timestamp": "2026-12-01T10:01:00Z",
                    "event": {"code": "4672", "outcome": "success"},
                    "host": {"name": "WS-01"},
                    "winlog": {"event_data": {"SubjectUserName": "alice", "SubjectDomainName": "VELOX"}},
                },
            },
            {
                "_id": "k3",
                "_source": {
                    "@timestamp": "2026-12-01T10:02:00Z",
                    "event": {"code": "4768"},
                    "host": {"name": "DC-01"},
                    "winlog": {"event_data": {"TargetUserName": "alice", "TargetDomainName": "VELOX", "Status": "0x0"}},
                },
            },
            {
                "_id": "k4",
                "_source": {
                    "@timestamp": "2026-12-01T10:03:00Z",
                    "event": {"code": "4771", "outcome": "failure"},
                    "host": {"name": "DC-01"},
                    "winlog": {"event_data": {"TargetUserName": "alice", "TargetDomainName": "VELOX"}},
                },
            },
            {
                "_id": "k5",
                "_source": {
                    "@timestamp": "2026-12-01T10:04:00Z",
                    "event": {"code": "4776", "outcome": "failure"},
                    "host": {"name": "DC-01"},
                    "winlog": {"event_data": {"TargetUserName": "alice", "TargetDomainName": "VELOX"}},
                },
            },
        ]

        res = self.ext.process_batch(hits)
        self.assertEqual(res.new_events, 5)

        windows = self.fs.get_entity_windows("authentication", "user", "velox\\alice")
        self.assertEqual(len(windows), 1)
        f = windows[0]["features"]
        self.assertEqual(f["explicit_credential_logons"], 1)
        self.assertEqual(f["privileged_logons"], 1)
        self.assertEqual(f["kerberos_tgt_requests"], 1)
        self.assertEqual(f["failed_kerberos_tgt"], 0)
        self.assertEqual(f["kerberos_preauth_failures"], 1)
        self.assertEqual(f["ntlm_validations"], 1)
        self.assertEqual(f["failed_ntlm_validations"], 1)


class TestDomainBehavioralExtractors(unittest.TestCase):

    def test_network_and_firewall_separation(self):
        net_ext = NetworkFeatureExtractor()
        fw_ext = FirewallFeatureExtractor()

        sysmon_net = NormalizedEvent(
            source_id="sysmon_windows",
            data_stream="logs-windows.sysmon_operational-default",
            document_id="n1",
            timestamp=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
            event_code="3",
            event_category=("network",),
            user_name="alice",
            user_domain="velox",
            host_name="ws-01",
            process_name="curl.exe",
            destination_ip="93.184.216.34",
            destination_port=9443,
            network_protocol="tcp",
            network_direction="outbound",
        )
        self.assertTrue(net_ext.supports(sysmon_net))
        self.assertFalse(fw_ext.supports(sysmon_net))
        obs = net_ext.extract_event(sysmon_net)
        self.assertEqual(len(obs), 3)  # host, user, process
        self.assertEqual(obs[0].counters["external_connections"], 1)
        self.assertEqual(obs[0].counters["unusual_port_connections"], 1)

        wfp_drop = NormalizedEvent(
            source_id="authentication",
            data_stream="logs-system.security-default",
            document_id="f1",
            timestamp=datetime(2026, 12, 1, 10, 1, tzinfo=timezone.utc),
            event_code="5152",
            event_category=("network",),
            event_outcome="failure",
            host_name="ws-01",
            destination_ip="203.0.113.10",
            destination_port=4444,
            network_protocol="tcp",
            network_direction="outbound",
        )
        self.assertFalse(net_ext.supports(wfp_drop))
        self.assertTrue(fw_ext.supports(wfp_drop))
        fw_obs = fw_ext.extract_event(wfp_drop)
        self.assertEqual(fw_obs[0].counters["firewall_blocked"], 1)
        self.assertEqual(fw_obs[0].counters["firewall_outbound_blocked"], 1)

    def test_dns_file_and_endpoint_extractors(self):
        dns_ext = DNSFeatureExtractor(long_domain_threshold=30)
        file_ext = FileFeatureExtractor()
        ep_ext = EndpointFeatureExtractor()

        dns_ev = NormalizedEvent(
            source_id="sysmon_windows",
            data_stream="logs-windows.sysmon_operational-default",
            document_id="d1",
            timestamp=datetime(2026, 12, 1, 10, 2, tzinfo=timezone.utc),
            event_code="22",
            event_category=("network", "dns"),
            host_name="ws-01",
            process_name="powershell.exe",
            dns_question_name="very-long-suspicious-subdomain-example.invalid",
            dns_response_code="9003",
        )
        dns_obs = dns_ext.extract_event(dns_ev)
        self.assertEqual(dns_obs[0].counters["dns_nxdomain_responses"], 1)
        self.assertEqual(dns_obs[0].counters["dns_long_domain_queries"], 1)

        fim_ev = NormalizedEvent(
            source_id="file_integrity",
            data_stream="logs-fim.event-default",
            document_id="fi1",
            timestamp=datetime(2026, 12, 1, 10, 3, tzinfo=timezone.utc),
            event_category=("file",),
            event_action="updated",
            host_name="srv-01",
            file_path=r"C:\Windows\System32\config\SAM",
            file_size=65536,
        )
        file_obs = file_ext.extract_event(fim_ev)
        self.assertEqual(file_obs[0].counters["fim_events"], 1)
        self.assertEqual(file_obs[0].counters["file_access_events"], 0)
        self.assertEqual(file_obs[0].counters["sensitive_path_touches"], 1)
        self.assertEqual(file_obs[0].extremes["max_file_size"], 65536.0)

        proc_ev = NormalizedEvent(
            source_id="sysmon_windows",
            data_stream="logs-windows.sysmon_operational-default",
            document_id="p1",
            timestamp=datetime(2026, 12, 1, 10, 4, tzinfo=timezone.utc),
            event_code="1",
            event_category=("process",),
            user_name="alice",
            user_domain="velox",
            host_name="ws-01",
            process_name="powershell.exe",
            process_parent_name="winword.exe",
            process_executable=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        )
        ep_obs = ep_ext.extract_event(proc_ev)
        self.assertEqual(ep_obs[0].counters["script_interpreter_executions"], 1)
        self.assertEqual(ep_obs[0].counters["suspicious_parent_child_chains"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
