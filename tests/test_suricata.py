import json
import tempfile
import unittest
from pathlib import Path

from ztna.service import ZTNAService
from ztna.suricata import SuricataEveIngestor


class SuricataIngestorTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        root = Path(self.tempdir.name)
        self.policy_path = root / "policies.json"
        self.policy_path.write_text(
            json.dumps({"max_device_risk_score": 40, "rules": []}),
            encoding="utf-8",
        )
        self.log_path = root / "eve.json"
        self.db_path = root / "ztna.db"
        self.service = ZTNAService(
            self.db_path, self.policy_path, egress_alert_bytes=1000
        )
        self.ingestor = SuricataEveIngestor(
            self.service, str(self.log_path), poll_interval=0.1
        )

    def tearDown(self):
        self.ingestor.stop()
        self.service.close()
        self.tempdir.cleanup()

    def test_ingests_suricata_alert_and_flow_with_detections_once(self):
        records = [
            {
                "timestamp": "2026-12-22T10:00:00.000000+0000",
                "event_type": "alert",
                "src_ip": "192.0.2.10",
                "dest_ip": "198.51.100.20",
                "src_port": 50123,
                "dest_port": 443,
                "proto": "TCP",
                "app_proto": "tls",
                "alert": {
                    "signature": "Suspicious test signature",
                    "category": "Potentially Bad Traffic",
                    "severity": 1,
                    "signature_id": 900001,
                },
            },
            {
                "timestamp": "2026-12-22T10:01:00.000000+0000",
                "event_type": "flow",
                "src_ip": "192.0.2.11",
                "dest_ip": "198.51.100.21",
                "proto": "TCP",
                "flow": {"bytes_toserver": 1500, "bytes_toclient": 300},
            },
        ]
        self.log_path.write_text(
            "".join(json.dumps(record) + "\n" for record in records),
            encoding="utf-8",
        )

        result = self.ingestor.poll_once()

        self.assertEqual(result, {
            "events_ingested": 2,
            "invalid_lines": 0,
            "alerts_created": 2,
        })
        events = self.service.list_network_events()
        self.assertEqual({event["event_type"] for event in events}, {"alert", "flow"})
        alert = next(event for event in events if event["event_type"] == "alert")
        self.assertEqual(alert["signature"], "Suspicious test signature")
        detections = self.service.list_alerts()
        self.assertEqual(
            {alert["rule"] for alert in detections},
            {"suricata-signature-alert", "suricata-high-egress-volume"},
        )
        self.assertEqual(self.ingestor.poll_once()["events_ingested"], 0)
        self.assertEqual(len(self.service.list_network_events()), 2)
        self.ingestor.stop()
        self.service.close()
        self.service = ZTNAService(
            self.db_path, self.policy_path, egress_alert_bytes=1000
        )
        self.ingestor = SuricataEveIngestor(
            self.service, str(self.log_path), poll_interval=0.1
        )
        self.assertEqual(self.ingestor.poll_once()["events_ingested"], 0)
        self.assertEqual(len(self.service.list_network_events()), 2)

    def test_waits_for_complete_lines_and_counts_invalid_json(self):
        complete = {
            "event_type": "dns",
            "src_ip": "192.0.2.30",
            "dest_ip": "192.0.2.53",
            "proto": "UDP",
            "dns": {"rrname": "example.test"},
        }
        partial = {
            "event_type": "http",
            "src_ip": "192.0.2.31",
            "dest_ip": "198.51.100.31",
            "proto": "TCP",
        }
        prefix = json.dumps(complete) + "\n{not-json}\n"
        self.log_path.write_text(prefix + json.dumps(partial)[:-5], encoding="utf-8")

        first = self.ingestor.poll_once()
        self.assertEqual(first["events_ingested"], 1)
        self.assertEqual(first["invalid_lines"], 1)
        self.assertEqual(len(self.service.list_network_events()), 1)

        with self.log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(partial)[-5:] + "\n")
        second = self.ingestor.poll_once()
        self.assertEqual(second["events_ingested"], 1)
        self.assertEqual(len(self.service.list_network_events()), 2)

    def test_detects_copytruncate_even_when_new_file_exceeds_old_offset(self):
        first = {
            "event_type": "dns",
            "src_ip": "192.0.2.40",
            "dest_ip": "192.0.2.53",
            "proto": "UDP",
        }
        self.log_path.write_text(json.dumps(first) + "\n", encoding="utf-8")
        self.assertEqual(self.ingestor.poll_once()["events_ingested"], 1)
        inode = self.log_path.stat().st_ino
        cursor = json.loads(
            self.service.storage.get_system_config(self.ingestor.cursor_key)
        )

        replacement = {
            "event_type": "dns",
            "src_ip": "192.0.2.41",
            "dest_ip": "192.0.2.53",
            "proto": "UDP",
            "padding": "x" * (cursor["offset"] + 100),
        }
        self.log_path.write_text(json.dumps(replacement) + "\n", encoding="utf-8")
        self.assertEqual(self.log_path.stat().st_ino, inode)
        self.assertGreater(self.log_path.stat().st_size, cursor["offset"])

        result = self.ingestor.poll_once()
        self.assertEqual(result["events_ingested"], 1)
        self.assertEqual(len(self.service.list_network_events()), 2)


if __name__ == "__main__":
    unittest.main()
