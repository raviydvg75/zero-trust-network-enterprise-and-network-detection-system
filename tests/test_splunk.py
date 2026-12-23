import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ztna.service import ZTNAService
from ztna.splunk import SplunkHECExporter
from ztna.suricata import normalize_eve_event


class FakeResponse:
    def __init__(self, status=200, body=b'{"text":"Success","code":0}'):
        self.status = status
        self.body = body

    def read(self, _limit):
        return self.body


class FakeHTTPSConnection:
    response = FakeResponse()
    requests = []

    def __init__(self, host, port, **kwargs):
        self.host = host
        self.port = port
        self.kwargs = kwargs

    def request(self, method, path, body, headers):
        self.requests.append((method, path, body, headers))

    def getresponse(self):
        return self.response

    def close(self):
        pass


class SplunkHECExporterTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.policy_path = self.root / "policies.json"
        self.policy_path.write_text(
            json.dumps({"max_device_risk_score": 40, "rules": []}),
            encoding="utf-8",
        )
        self.service = ZTNAService(self.root / "ztna.db", self.policy_path)
        self.exporter = SplunkHECExporter(
            self.service.storage,
            "https://splunk.example.test:8088",
            "test-hec-token",
        )
        self.service.set_siem_exporter(self.exporter)
        FakeHTTPSConnection.requests = []
        FakeHTTPSConnection.response = FakeResponse()

    def tearDown(self):
        self.service.close()
        self.tempdir.cleanup()

    def test_requires_verified_https_and_collector_url(self):
        with self.assertRaisesRegex(ValueError, "HTTPS URL"):
            SplunkHECExporter(
                self.service.storage, "http://splunk.example.test:8088", "token"
            )
        with self.assertRaisesRegex(ValueError, "collector/event"):
            SplunkHECExporter(
                self.service.storage,
                "https://splunk.example.test:8088/services/admin",
                "token",
            )

    def test_telemetry_and_detections_are_queued_and_delivered(self):
        self.service.ingest_telemetry({
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.20",
            "protocol": "TCP",
            "bytes_out": 100_000_001,
            "bytes_in": 20,
            "allowed": False,
            "dst_port": 443,
        })
        pending = self.service.storage.pending_siem_events()
        self.assertEqual(
            {event["payload"]["event_type"] for event in pending},
            {"network_flow", "detection"},
        )
        with patch("ztna.splunk.http.client.HTTPSConnection", FakeHTTPSConnection):
            delivered = sum(
                self.exporter.deliver_pending_once() for _ in range(3)
            )

        self.assertEqual(delivered, 3)
        self.assertEqual(self.service.storage.siem_outbox_summary()["pending"], 0)
        self.assertTrue(self.exporter.status()["connected"])
        requests = FakeHTTPSConnection.requests
        self.assertEqual(len(requests), 3)
        method, path, body, headers = requests[0]
        self.assertEqual((method, path), ("POST", "/services/collector/event"))
        self.assertEqual(headers["Authorization"], "Splunk test-hec-token")
        event = json.loads(body)["event"]
        self.assertEqual(event["event_type"], "network_flow")
        self.assertIn("event_id", event)

    def test_normalized_suricata_events_are_queued(self):
        event = normalize_eve_event(
            {
                "timestamp": "2026-12-23T09:00:00.000000+0000",
                "event_type": "alert",
                "src_ip": "192.0.2.10",
                "dest_ip": "198.51.100.20",
                "proto": "TCP",
                "alert": {
                    "signature": "Test alert",
                    "category": "Test",
                    "severity": 1,
                    "signature_id": 900001,
                },
            },
            "suricata-http:test",
            "suricata_http",
        )
        self.service.record_network_event(event)

        pending = self.service.storage.pending_siem_events()
        self.assertIn("network_event", {
            item["payload"]["ztn_event_type"] for item in pending
        })
        self.assertIn("detection", {
            item["payload"]["ztn_event_type"] for item in pending
        })

    def test_failed_delivery_stays_queued_and_does_not_expose_token(self):
        self.exporter.enqueue("detection", "alert-1", {"severity": "high"})
        FakeHTTPSConnection.response = FakeResponse(503, b"secret response body")
        with patch("ztna.splunk.http.client.HTTPSConnection", FakeHTTPSConnection):
            self.assertEqual(self.exporter.deliver_pending_once(), 0)

        self.assertEqual(self.service.storage.siem_outbox_summary()["pending"], 1)
        self.assertIn("HTTP 503", self.exporter.status()["last_error"])
        self.assertNotIn("test-hec-token", self.exporter.status()["last_error"])
        self.assertNotIn("secret response body", self.exporter.status()["last_error"])

    def test_rejects_non_success_hec_acknowledgement(self):
        self.exporter.enqueue("network_event", "event-1", {"event_type": "flow"})
        FakeHTTPSConnection.response = FakeResponse(
            body=b'{"text":"Invalid token","code":4}'
        )
        with patch("ztna.splunk.http.client.HTTPSConnection", FakeHTTPSConnection):
            self.assertEqual(self.exporter.deliver_pending_once(), 0)
        self.assertIn("rejected", self.exporter.status()["last_error"])
        self.assertNotIn("Invalid token", self.exporter.status()["last_error"])


if __name__ == "__main__":
    unittest.main()
