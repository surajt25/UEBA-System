"""
Unit tests for normalization.validators, normalization.ecs_mapper,
and normalization.event_normalizer.
Runs strictly offline.
"""

import unittest
from datetime import timezone

from normalization.event_normalizer import EventNormalizer
from normalization.validators import (
    extract_basename,
    is_internal_ip,
    normalize_ip,
    parse_int,
    parse_utc_timestamp,
    split_domain_user,
)


class TestValidators(unittest.TestCase):

    def test_parse_utc_timestamp(self):
        dt = parse_utc_timestamp("2026-12-01T14:30:00+05:30")
        self.assertEqual(dt.tzinfo, timezone.utc)
        self.assertEqual(dt.hour, 9)
        self.assertEqual(dt.minute, 0)

        with self.assertRaises(ValueError):
            parse_utc_timestamp("2026-12-01T14:30:00")

    def test_parse_int_and_ip(self):
        self.assertEqual(parse_int("0x1a4", min_value=0), 420)
        self.assertEqual(parse_int("443", min_value=0, max_value=65535), 443)
        self.assertIsNone(parse_int("70000", min_value=0, max_value=65535))
        self.assertIsNone(parse_int("-"))

        self.assertEqual(normalize_ip("10.0.1.5"), "10.0.1.5")
        self.assertTrue(is_internal_ip("10.0.1.5"))
        self.assertFalse(is_internal_ip("8.8.8.8"))
        self.assertIsNone(normalize_ip("-"))
        self.assertIsNone(normalize_ip("not-an-ip"))

    def test_split_domain_user_and_basename(self):
        self.assertEqual(split_domain_user("VELOX\\Alice"), ("velox", "alice"))
        self.assertEqual(split_domain_user("bob@velox.local"), ("velox.local", "bob"))
        self.assertEqual(extract_basename(r"C:\Windows\System32\cmd.exe"), "cmd.exe")
        self.assertEqual(extract_basename("/usr/bin/curl"), "curl")


class TestEventNormalizer(unittest.TestCase):

    def setUp(self):
        self.normalizer = EventNormalizer()

    def test_windows_security_4624_4688_and_5156(self):
        hit_4624 = {
            "_id": "sec-1",
            "_source": {
                "@timestamp": "2026-12-01T08:00:00Z",
                "event": {"code": "4624", "category": ["authentication"]},
                "host": {"name": "WS-01"},
                "winlog": {
                    "event_data": {
                        "SubjectUserName": "WS-01$",
                        "SubjectDomainName": "VELOX",
                        "SubjectLogonId": "0x3e7",
                        "TargetUserName": "alice",
                        "TargetDomainName": "VELOX",
                        "TargetLogonId": "0xABCD",
                        "LogonType": "2",
                        "IpAddress": "10.10.1.25",
                    }
                },
            },
        }
        ev_auth = self.normalizer.normalize_hit("authentication", hit_4624)
        self.assertEqual(ev_auth.qualified_user, "velox\\alice")
        self.assertEqual(ev_auth.logon_id, "0xabcd")
        self.assertEqual(ev_auth.event_outcome, "success")
        self.assertEqual(ev_auth.source_ip, "10.10.1.25")

        hit_4688 = {
            "_id": "sec-2",
            "_source": {
                "@timestamp": "2026-12-01T08:01:00Z",
                "event": {"code": "4688", "category": ["process"]},
                "host": {"name": "WS-01"},
                "process": {"executable": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "pid": 4120},
                "winlog": {
                    "event_data": {
                        "SubjectUserName": "alice",
                        "SubjectDomainName": "VELOX",
                        "SubjectLogonId": "0xABCD",
                    }
                },
            },
        }
        ev_proc = self.normalizer.normalize_hit("authentication", hit_4688)
        self.assertEqual(ev_proc.qualified_user, "velox\\alice")
        self.assertEqual(ev_proc.process_name, "powershell.exe")

        hit_5156 = {
            "_id": "sec-3",
            "_source": {
                "@timestamp": "2026-12-01T08:02:00Z",
                "event": {"code": "5156"},
                "host": {"name": "WS-01"},
                "source": {"ip": "10.10.1.25", "port": 51234},
                "destination": {"ip": "198.51.100.10", "port": 443},
                "winlog": {
                    "event_data": {
                        "Direction": "%%14593",
                        "Protocol": "6",
                        "ProcessID": "4120",
                    }
                },
            },
        }
        ev_wfp = self.normalizer.normalize_hit("authentication", hit_5156)
        self.assertEqual(ev_wfp.network_direction, "outbound")
        self.assertEqual(ev_wfp.network_protocol, "tcp")
        self.assertEqual(ev_wfp.event_outcome, "success")
        self.assertEqual(ev_wfp.process_pid, 4120)

    def test_sysmon_windows_adapters(self):
        hit_net = {
            "_id": "sys-3",
            "_source": {
                "@timestamp": "2026-12-01T08:05:00Z",
                "event": {"code": "3"},
                "host": {"name": "WS-01"},
                "winlog": {
                    "event_data": {
                        "User": "VELOX\\alice",
                        "Image": r"C:\Program Files\App\client.exe",
                        "ProcessId": "2048",
                        "SourceIp": "10.10.1.25",
                        "SourcePort": "50120",
                        "DestinationIp": "203.0.113.5",
                        "DestinationPort": "8443",
                        "DestinationHostname": "api.example.net",
                        "Protocol": "tcp",
                        "Initiated": "true",
                    }
                },
            },
        }
        ev_net = self.normalizer.normalize_hit("sysmon_windows", hit_net)
        self.assertEqual(ev_net.qualified_user, "velox\\alice")
        self.assertEqual(ev_net.process_name, "client.exe")
        self.assertEqual(ev_net.network_direction, "outbound")
        self.assertEqual(ev_net.destination_port, 8443)
        self.assertEqual(ev_net.destination_domain, "api.example.net")

        hit_dns = {
            "_id": "sys-22",
            "_source": {
                "@timestamp": "2026-12-01T08:06:00Z",
                "event": {"code": "22"},
                "host": {"name": "WS-01"},
                "winlog": {
                    "event_data": {
                        "User": "VELOX\\alice",
                        "Image": r"C:\Windows\System32\svchost.exe",
                        "QueryName": "Update.Example.COM",
                        "QueryStatus": "0",
                    }
                },
            },
        }
        ev_dns = self.normalizer.normalize_hit("sysmon_windows", hit_dns)
        self.assertEqual(ev_dns.dns_question_name, "update.example.com")
        self.assertEqual(ev_dns.dns_response_code, "0")
        self.assertIn("dns", ev_dns.event_category)

    def test_batch_isolates_malformed_events(self):
        hits = [
            {
                "_id": "good-1",
                "_source": {
                    "@timestamp": "2026-12-01T08:00:00Z",
                    "event": {"category": ["file"], "action": "created"},
                    "host": {"name": "FS-01"},
                    "file": {"path": r"C:\Data\report.xlsx", "size": 1024},
                },
            },
            {
                "_id": "bad-1",
                "_source": {
                    "@timestamp": "not-a-timestamp",
                },
            },
        ]
        result = self.normalizer.normalize_batch("file_integrity", hits)
        self.assertEqual(result.received_events, 2)
        self.assertEqual(len(result.normalized_events), 1)
        self.assertEqual(len(result.failures), 1)
        self.assertEqual(result.failures[0].document_id, "bad-1")
        self.assertEqual(result.failures[0].error_type, "ValueError")


if __name__ == "__main__":
    unittest.main(verbosity=2)
