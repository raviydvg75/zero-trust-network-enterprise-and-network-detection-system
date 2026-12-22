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

    def test_identity_and_device_updates_change_access_and_trust(self):
        updated_device = self.service.update_device(
            self.device["id"],
            {"risk_score": 90, "compliant": False},
        )
        self.assertEqual(updated_device["risk_score"], 90)
        self.assertEqual(updated_device["trust_state"], "untrusted")
        denied_posture = self.service.decide_access({
            "identity_id": self.identity["id"],
            "device_id": self.device["id"],
            "resource": "dashboard",
        })
        self.assertFalse(denied_posture["allowed"])
        self.assertEqual(denied_posture["reason"], "device is not compliant")

        updated_identity = self.service.update_identity(
            self.identity["id"],
            {"name": "Inactive Analyst", "active": False},
        )
        self.assertEqual(updated_identity["name"], "Inactive Analyst")
        self.assertFalse(updated_identity["active"])
        denied_identity = self.service.decide_access({
            "identity_id": self.identity["id"],
            "device_id": self.device["id"],
            "resource": "dashboard",
        })
        self.assertFalse(denied_identity["allowed"])
        self.assertEqual(denied_identity["reason"], "identity is inactive")

    def test_access_policy_changes_persist_and_can_be_deleted(self):
        policy = self.service.create_access_policy({
            "name": "temporary-policy",
            "resource": "temporary-resource",
            "roles": ["analyst"],
            "effect": "allow",
        })
        updated = self.service.update_access_policy(
            policy["id"],
            {"name": "updated-policy", "enabled": False, "priority": 50},
        )
        self.assertEqual(updated["name"], "updated-policy")
        self.assertFalse(updated["enabled"])

        self.service.close()
        self.service = ZTNAService(
            self.db_path, Path(self.tempdir.name) / "policies.json", egress_alert_bytes=1000
        )
        persisted = next(
            rule for rule in self.service.get_policies()["rules"]
            if rule["id"] == policy["id"]
        )
        self.assertEqual(persisted["name"], "updated-policy")
        self.assertFalse(persisted["enabled"])
        self.assertEqual(
            self.service.delete_access_policy(policy["id"]),
            {"deleted": True, "id": policy["id"]},
        )
        self.assertNotIn(
            policy["id"],
            [rule["id"] for rule in self.service.get_policies()["rules"]],
        )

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

    def test_administrator_password_is_hashed_and_checked(self):
        password = "correct horse battery staple"
        email = "admin@example.test"
        self.assertTrue(self.service.initialize_admin("NetworkAdmin", password, email))
        admin = self.service.storage.get_admin()
        self.assertNotEqual(admin["password_hash"], password.encode())
        self.assertEqual(admin["email"], email)
        self.assertTrue(self.service.authenticate_admin("networkadmin", password))
        self.assertFalse(self.service.authenticate_admin("NetworkAdmin", "wrong password"))
        self.assertTrue(
            self.service.initialize_admin(
                "AnotherAdmin", "another valid admin password", "other@example.test"
            )
        )
        unchanged = self.service.storage.get_admin()
        self.assertEqual(unchanged["username"], "NetworkAdmin")
        self.assertEqual(unchanged["email"], email)
        with self.assertRaisesRegex(ValueError, "between 12 and 256"):
            self.service.initialize_admin("ShortPassword", "too-short", email)
        with self.assertRaisesRegex(ValueError, "between 12 and 256"):
            self.service.initialize_admin("BlankPassword", " " * 12, email)
        replacement = "replacement password is sufficiently long"
        self.assertTrue(self.service.reset_admin_password(replacement))
        self.assertTrue(self.service.authenticate_admin("NetworkAdmin", replacement))
        self.assertFalse(self.service.authenticate_admin("NetworkAdmin", password))
        with self.assertRaisesRegex(ValueError, "between 12 and 256"):
            self.service.reset_admin_password("too-short")
        reopened = ZTNAService(
            self.db_path, Path(self.tempdir.name) / "policies.json", egress_alert_bytes=1000
        )
        try:
            self.assertTrue(reopened.authenticate_admin("NetworkAdmin", replacement))
        finally:
            reopened.close()

    def test_existing_admin_schema_migrates_before_configured_seed(self):
        legacy_db_path = Path(self.tempdir.name) / "legacy-admin.db"
        with sqlite3.connect(legacy_db_path) as connection:
            connection.execute(
                """
                CREATE TABLE admin_user (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
        service = ZTNAService(
            legacy_db_path, Path(self.tempdir.name) / "policies.json", egress_alert_bytes=1000
        )
        try:
            password = "legacy database admin password"
            self.assertTrue(
                service.initialize_admin("LegacyAdmin", password, "legacy@example.test")
            )
            admin = service.storage.get_admin()
            self.assertEqual(admin["email"], "legacy@example.test")
            self.assertTrue(service.authenticate_admin("LegacyAdmin", password))
        finally:
            service.close()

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
        self.service.create_access_policy(
            {
                "name": "deny-dashboard",
                "resource": "dashboard",
                "roles": ["analyst"],
                "effect": "deny",
            }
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

    def test_recent_flow_and_decision_history_are_queryable(self):
        decision = self.service.decide_access(
            {"identity_id": self.identity["id"], "device_id": self.device["id"], "resource": "dashboard"}
        )
        self.service.ingest_telemetry(
            {
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.8",
                "protocol": "UDP",
                "bytes_out": 20,
                "bytes_in": 30,
                "identity_id": self.identity["id"],
                "device_id": self.device["id"],
            }
        )
        self.assertIs(self.service.list_decisions()[0]["allowed"], True)
        self.assertEqual(self.service.list_decisions()[0]["id"], decision["id"])
        flow = self.service.list_flows()[0]
        self.assertIs(flow["allowed"], True)
        self.assertEqual(flow["identity_id"], self.identity["id"])
        self.assertEqual(flow["device_id"], self.device["id"])
        self.assertIsNone(flow["policy_allowed"])

    def test_telemetry_rejects_unknown_or_mismatched_correlation(self):
        base = {
            "src_ip": "10.0.0.1",
            "dst_ip": "203.0.113.8",
            "protocol": "TCP",
            "bytes_out": 1,
            "bytes_in": 1,
        }
        with self.assertRaises(NotFoundError):
            self.service.ingest_telemetry({**base, "identity_id": "missing"})
        with self.assertRaisesRegex(ValueError, "must belong"):
            self.service.ingest_telemetry({**base, "device_id": self.device["id"]})

    def test_invalid_telemetry_and_unknown_alert_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "valid IP"):
            self.service.ingest_telemetry(
                {"src_ip": "not-an-ip", "dst_ip": "203.0.113.8", "protocol": "TCP", "bytes_out": 1, "bytes_in": 1}
            )
        with self.assertRaises(NotFoundError):
            self.service.acknowledge_alert("missing")

    def test_department_segments_default_deny_and_deny_overrides_allow(self):
        self.service.create_network_segment(
            {"department": "Finance", "cidr": "10.10.0.0/24"}
        )
        self.service.create_network_segment(
            {"department": "Engineering", "cidr": "10.20.0.0/24"}
        )
        self.service.update_identity_access(
            self.identity["id"], {"role": "analyst", "department": "Finance"}
        )
        base_flow = {
            "src_ip": "10.10.0.8",
            "dst_ip": "10.20.0.9",
            "protocol": "TCP",
            "dst_port": 443,
            "bytes_out": 12,
            "bytes_in": 20,
            "identity_id": self.identity["id"],
            "allowed": True,
        }

        denied = self.service.ingest_telemetry(base_flow)
        self.assertFalse(denied["flow"]["policy_allowed"])
        self.assertEqual(denied["flow"]["source_segment"], "Finance")
        self.assertEqual(denied["flow"]["destination_segment"], "Engineering")
        self.assertEqual(denied["alerts"][0]["rule"], "firewall-policy-mismatch")
        acknowledged = self.service.acknowledge_alert(denied["alerts"][0]["id"])
        self.assertTrue(acknowledged["acknowledged"])

        self.service.create_firewall_rule({
            "name": "Finance analyst HTTPS",
            "source_department": "Finance",
            "destination_department": "Engineering",
            "protocol": "TCP",
            "destination_port": 443,
            "roles": ["analyst"],
            "effect": "allow",
        })
        allowed = self.service.ingest_telemetry(base_flow)
        self.assertTrue(allowed["flow"]["policy_allowed"])
        self.assertEqual(allowed["flow"]["policy_reason"], "firewall rule Finance analyst HTTPS allowed traffic")

        self.service.create_firewall_rule({
            "name": "Deny Finance HTTPS",
            "source_department": "Finance",
            "destination_department": "Engineering",
            "protocol": "TCP",
            "destination_port": 443,
            "roles": ["analyst"],
            "effect": "deny",
            "priority": 1000,
        })
        deny_override = self.service.ingest_telemetry(base_flow)
        self.assertFalse(deny_override["flow"]["policy_allowed"])
        self.assertEqual(deny_override["flow"]["policy_reason"], "firewall rule Deny Finance HTTPS denied traffic")

    def test_segment_and_role_assignment_validation_and_alerts(self):
        self.service.create_network_segment(
            {"department": "Finance", "cidr": "10.10.0.0/24"}
        )
        with self.assertRaisesRegex(ValueError, "must not overlap"):
            self.service.create_network_segment(
                {"department": "Operations", "cidr": "10.10.0.0/25"}
            )
        with self.assertRaisesRegex(ValueError, "configured network segment"):
            self.service.update_identity_access(
                self.identity["id"], {"role": "employee", "department": "Unknown"}
            )
        self.service.update_identity_access(
            self.identity["id"], {"role": "analyst", "department": "Finance"}
        )
        mismatch = self.service.ingest_telemetry({
            "src_ip": "10.20.0.8",
            "dst_ip": "203.0.113.8",
            "protocol": "UDP",
            "bytes_out": 1,
            "bytes_in": 1,
            "identity_id": self.identity["id"],
            "allowed": False,
        })
        self.assertFalse(mismatch["flow"]["policy_allowed"])
        self.assertEqual(mismatch["alerts"][-1]["rule"], "segment-identity-mismatch")

        protected_roles = {
            "active_directory": "directory_admin",
            "network_configuration": "network_admin",
            "role_management": "security_admin",
        }
        for resource, role in protected_roles.items():
            self.service.create_access_policy({
                "name": f"{role}-only",
                "resource": resource,
                "roles": [role],
                "effect": "allow",
            })
            denied = self.service.decide_access({
                "identity_id": self.identity["id"],
                "device_id": self.device["id"],
                "resource": resource,
            })
            self.assertFalse(denied["allowed"])
            alert = next(
                item for item in self.service.list_alerts()
                if item.get("details", {}).get("resource") == resource
            )
            self.assertEqual(alert["rule"], "privileged-resource-denied")
            self.assertIsNone(alert["flow_id"])
            self.assertTrue(self.service.acknowledge_alert(alert["id"])["acknowledged"])
            self.service.update_identity_access(
                self.identity["id"], {"role": role, "department": "Finance"}
            )
            allowed = self.service.decide_access({
                "identity_id": self.identity["id"],
                "device_id": self.device["id"],
                "resource": resource,
            })
            self.assertTrue(allowed["allowed"])
            self.service.update_identity_access(
                self.identity["id"], {"role": "analyst", "department": "Finance"}
            )

    def test_legacy_identity_and_telemetry_schema_migrate(self):
        legacy_path = Path(self.tempdir.name) / "legacy-schema.db"
        with sqlite3.connect(legacy_path) as connection:
            connection.executescript(
                """
                CREATE TABLE identities (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL,
                    role TEXT NOT NULL, active INTEGER NOT NULL, created_at TEXT NOT NULL
                );
                INSERT INTO identities VALUES (
                    'legacy-id', 'Legacy User', 'legacy@example.test', 'analyst', 1,
                    '2025-01-01T00:00:00+00:00'
                );
                CREATE TABLE telemetry (
                    id TEXT PRIMARY KEY, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL, bytes_out INTEGER NOT NULL, bytes_in INTEGER NOT NULL,
                    allowed INTEGER NOT NULL, identity_id TEXT, device_id TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )
        migrated = ZTNAService(
            legacy_path, Path(self.tempdir.name) / "policies.json", egress_alert_bytes=1000
        )
        try:
            self.assertEqual(migrated.storage.get_identity("legacy-id")["department"], "General")
            flow = migrated.ingest_telemetry({
                "src_ip": "10.0.0.2",
                "dst_ip": "10.0.0.3",
                "protocol": "UDP",
                "bytes_out": 1,
                "bytes_in": 1,
            })["flow"]
            self.assertIsNone(flow["policy_allowed"])
            self.assertEqual(migrated.list_flows()[0]["id"], flow["id"])
        finally:
            migrated.close()


if __name__ == "__main__":
    unittest.main()
