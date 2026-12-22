import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from ztna.service import NotFoundError, ZTNAService


POLICIES = {
    "max_device_risk_score": 40,
    "rules": [
        {"name": "analyst-dashboard", "resource": "dashboard", "roles": ["analyst"], "effect": "allow"}
    ],
}


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        policy_path = Path(self.tempdir.name) / "policies.json"
        policy_path.write_text(json.dumps(POLICIES), encoding="utf-8")
        self.db_path = str(Path(self.tempdir.name) / "test.db")
        self.service = ZTNAService(
            self.db_path, policy_path, egress_alert_bytes=1000
        )
        self.identity = self.service.create_identity(
            {"name": "Analyst", "email": "analyst@example.test", "role": "analyst"}
        )
        self.device = self.service.create_device(
            {
                "identity_id": self.identity["id"],
                "compliant": True,
                "encrypted": True,
                "risk_score": 10,
            }
        )

    def tearDown(self):
        self.service.close()
        self.tempdir.cleanup()

    def test_explicit_policy_allows_and_unknown_resource_denies(self):
        allowed = self.service.decide_access(
            {"identity_id": self.identity["id"], "device_id": self.device["id"], "resource": "dashboard"}
        )
        denied = self.service.decide_access(
            {"identity_id": self.identity["id"], "device_id": self.device["id"], "resource": "payroll"}
        )
        self.assertTrue(allowed["allowed"])
        self.assertEqual(allowed["policy_name"], "analyst-dashboard")
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["reason"], "no matching allow policy")
        self.assertEqual(len(self.service.list_audit()), 4)

    def test_list_endpoints_return_json_boolean_values(self):
        identity = self.service.list_identities()[0]
        device = self.service.list_devices()[0]
        self.assertIs(identity["active"], True)
        self.assertIs(device["compliant"], True)
        self.assertIs(device["encrypted"], True)

    def test_records_are_committed_for_other_connections(self):
        with sqlite3.connect(self.db_path) as connection:
            identity_count = connection.execute(
                "SELECT COUNT(*) FROM identities"
            ).fetchone()[0]
            device_count = connection.execute(
                "SELECT COUNT(*) FROM devices"
            ).fetchone()[0]
        self.assertEqual(identity_count, 1)
        self.assertEqual(device_count, 1)

    def test_posture_violation_denies_even_when_policy_matches(self):
        device = self.service.create_device(
            {
                "identity_id": self.identity["id"],
                "compliant": True,
                "encrypted": False,
                "risk_score": 0,
            }
        )
        decision = self.service.decide_access(
            {"identity_id": self.identity["id"], "device_id": device["id"], "resource": "dashboard"}
        )
        self.assertFalse(decision["allowed"])
        self.assertEqual(decision["reason"], "device storage is not encrypted")

    def test_explicit_deny_overrides_matching_allow_rule(self):
        self.service.policies["rules"].append(
            {"name": "deny-dashboard", "resource": "dashboard", "roles": ["analyst"], "effect": "deny"}
        )
        decision = self.service.decide_access(
            {"identity_id": self.identity["id"], "device_id": self.device["id"], "resource": "dashboard"}
        )
        self.assertFalse(decision["allowed"])
        self.assertEqual(decision["policy_name"], "deny-dashboard")

    def test_telemetry_generates_threshold_and_blocked_flow_alerts(self):
        result = self.service.ingest_telemetry(
            {
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.8",
                "protocol": "tcp",
                "bytes_out": 1000,
                "bytes_in": 12,
                "allowed": False,
            }
        )
        self.assertEqual({alert["rule"] for alert in result["alerts"]}, {"blocked-flow", "high-egress-volume"})
        self.assertEqual(self.service.summary()["open_alerts"], 2)
        acknowledged = self.service.acknowledge_alert(result["alerts"][0]["id"])
        self.assertEqual(acknowledged["acknowledged"], 1)
        self.assertEqual(self.service.summary()["open_alerts"], 1)

    def test_invalid_telemetry_and_unknown_alert_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "valid IP"):
            self.service.ingest_telemetry(
                {"src_ip": "not-an-ip", "dst_ip": "203.0.113.8", "protocol": "TCP", "bytes_out": 1, "bytes_in": 1}
            )
        with self.assertRaises(NotFoundError):
            self.service.acknowledge_alert("missing")


if __name__ == "__main__":
    unittest.main()
