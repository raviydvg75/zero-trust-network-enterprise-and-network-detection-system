import json
import os
from http.cookiejar import CookieJar
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener, urlopen

from ztna.server import _send_reset_email, create_server


API_TOKEN = "test-token-with-more-than-thirty-two-characters"
INGEST_TOKEN = "ingest-token-with-more-than-thirty-two-characters"


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        policy_path = Path(self.tempdir.name) / "policies.json"
        policy_path.write_text(
            json.dumps(
                {
                    "max_device_risk_score": 40,
                    "rules": [
                        {
                            "name": "analyst-dashboard",
                            "resource": "dashboard",
                            "roles": ["analyst"],
                            "effect": "allow",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with patch.dict(os.environ, {
            "ZTN_ADMIN_USERNAME": "NetworkAdmin",
            "ZTN_ADMIN_PASSWORD": "initial admin password with length",
            "ZTN_ADMIN_EMAIL": "admin@example.test",
        }):
            self.server = create_server(
                host="127.0.0.1",
                port=0,
                db_path=str(Path(self.tempdir.name) / "test.db"),
                api_token=API_TOKEN,
                policy_path=str(policy_path),
            )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()
        self.server.service.close()
        self.tempdir.cleanup()

    def test_dashboard_health_and_write_authentication(self):
        with urlopen(self.base_url + "/") as response:
            self.assertEqual(response.status, 200)
            dashboard = response.read()
            self.assertIn(b"Sentinel Zero", dashboard)
            for form_id in (
                b"auth-form", b"identity-form", b"device-form",
                b"access-form", b"telemetry-form", b"segment-form",
                b"firewall-form", b"role-form",
            ):
                self.assertIn(form_id, dashboard)
            self.assertIn(b'id="refresh"', dashboard)
            for panel_id in (b'id="network-activity"', b'id="decision-history"'):
                self.assertIn(panel_id, dashboard)
        with urlopen(self.base_url + "/api/health") as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(json.load(response)["status"], "ok")

        payload = json.dumps(
            {"name": "Operator", "email": "operator@example.test", "role": "admin"}
        ).encode()
        request = Request(
            self.base_url + "/api/identities",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as error:
            urlopen(request)
        self.assertEqual(error.exception.code, 401)

        request.add_header("Authorization", f"Bearer {API_TOKEN}")
        with urlopen(request) as response:
            self.assertEqual(response.status, 201)
            self.assertEqual(json.load(response)["role"], "admin")

    def test_non_loopback_bind_requires_token(self):
        with self.assertRaisesRegex(ValueError, "at least 32 characters"):
            create_server(
                host="0.0.0.0",
                port=0,
                db_path=str(Path(self.tempdir.name) / "unsafe.db"),
                api_token="short",
                policy_path=str(Path(self.tempdir.name) / "policies.json"),
            )

    def test_non_loopback_bind_requires_secure_cookie_configuration(self):
        with patch.dict(os.environ, {"ZTN_COOKIE_SECURE": ""}):
            with self.assertRaisesRegex(ValueError, "ZTN_COOKIE_SECURE=1"):
                create_server(
                    host="0.0.0.0",
                    port=0,
                    db_path=str(Path(self.tempdir.name) / "insecure-cookie.db"),
                    api_token=API_TOKEN,
                    policy_path=str(Path(self.tempdir.name) / "policies.json"),
                )

    def test_platform_port_is_used_when_no_application_port_is_set(self):
        with patch.dict(os.environ, {"PORT": "0"}, clear=True):
            server = create_server(
                host="127.0.0.1",
                db_path=str(Path(self.tempdir.name) / "platform-port.db"),
                api_token="",
                policy_path=str(Path(self.tempdir.name) / "policies.json"),
            )
        try:
            self.assertGreater(server.server_address[1], 0)
        finally:
            server.server_close()
            server.service.close()

    def test_api_token_rejects_non_ascii_and_whitespace(self):
        for token in ("tök" * 12, "token with spaces"):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "ASCII"):
                create_server(
                    host="127.0.0.1",
                    port=0,
                    db_path=str(Path(self.tempdir.name) / "invalid-token.db"),
                    api_token=token,
                    policy_path=str(Path(self.tempdir.name) / "policies.json"),
                )

    def test_partial_admin_configuration_is_rejected(self):
        with patch.dict(os.environ, {
            "ZTN_ADMIN_USERNAME": "NetworkAdmin",
            "ZTN_ADMIN_PASSWORD": "",
            "ZTN_ADMIN_EMAIL": "",
        }):
            with self.assertRaisesRegex(ValueError, "configure ZTN_ADMIN_USERNAME"):
                create_server(
                    host="127.0.0.1",
                    port=0,
                    db_path=str(Path(self.tempdir.name) / "partial-admin.db"),
                    api_token="",
                    policy_path=str(Path(self.tempdir.name) / "policies.json"),
                )

    def test_admin_can_be_seeded_without_recovery_email(self):
        with patch.dict(os.environ, {
            "ZTN_ADMIN_USERNAME": "FirstAdmin",
            "ZTN_ADMIN_PASSWORD": "first admin password is long",
            "ZTN_ADMIN_EMAIL": "",
        }):
            server = create_server(
                host="127.0.0.1",
                port=0,
                db_path=str(Path(self.tempdir.name) / "admin-without-email.db"),
                api_token="",
                policy_path=str(Path(self.tempdir.name) / "policies.json"),
            )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        opener = build_opener(HTTPCookieProcessor(CookieJar()))
        try:
            with opener.open(base_url + "/api/auth/status") as response:
                status = json.load(response)
            self.assertTrue(status["configured"])
            self.assertFalse(status["password_reset_available"])
            request = Request(
                base_url + "/api/auth/login",
                data=json.dumps({
                    "username": "FirstAdmin",
                    "password": "first admin password is long",
                }).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(request) as response:
                self.assertEqual(response.status, 200)
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()
            server.service.close()

    def test_flow_and_decision_history_endpoints(self):
        headers = {"Authorization": f"Bearer {API_TOKEN}", "Content-Type": "application/json"}

        def request_json(method, path, payload=None):
            data = json.dumps(payload).encode() if payload is not None else None
            request = Request(self.base_url + path, data=data, headers=headers, method=method)
            with urlopen(request) as response:
                return json.load(response)

        identity = request_json(
            "POST",
            "/api/identities",
            {"name": "Analyst", "email": "analyst@example.test", "role": "analyst"},
        )
        device = request_json(
            "POST",
            "/api/devices",
            {
                "identity_id": identity["id"],
                "compliant": True,
                "encrypted": True,
                "risk_score": 5,
            },
        )
        request_json(
            "POST",
            "/api/access/decisions",
            {
                "identity_id": identity["id"],
                "device_id": device["id"],
                "resource": "dashboard",
            },
        )
        request_json(
            "POST",
            "/api/telemetry",
            {
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.8",
                "protocol": "TCP",
                "bytes_out": 8,
                "bytes_in": 4,
                "identity_id": identity["id"],
                "device_id": device["id"],
            },
        )
        decisions = request_json("GET", "/api/decisions")["decisions"]
        flows = request_json("GET", "/api/flows")["flows"]
        self.assertEqual(len(decisions), 1)
        self.assertTrue(decisions[0]["allowed"])
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["identity_id"], identity["id"])
        self.assertTrue(flows[0]["allowed"])

    def test_api_lifecycle_operations_and_integrations_status(self):
        headers = {
            "Authorization": f"Bearer {API_TOKEN}",
            "Content-Type": "application/json",
        }

        def request_json(method, path, payload=None, authenticated=True):
            request_headers = dict(headers) if authenticated else {
                "Content-Type": "application/json",
            }
            data = json.dumps(payload).encode() if payload is not None else None
            request = Request(
                self.base_url + path,
                data=data,
                headers=request_headers,
                method=method,
            )
            try:
                with urlopen(request) as response:
                    return response.status, json.load(response)
            except HTTPError as error:
                return error.code, json.load(error)

        self.assertEqual(
            request_json("POST", "/api/identities", {
                "name": "Lifecycle User",
                "email": "lifecycle@example.test",
                "role": "analyst",
            }, authenticated=False)[0],
            401,
        )
        status, identity = request_json("POST", "/api/identities", {
            "name": "Lifecycle User",
            "email": "lifecycle@example.test",
            "role": "analyst",
        })
        self.assertEqual(status, 201)
        status, device = request_json("POST", "/api/devices", {
            "identity_id": identity["id"],
            "compliant": True,
            "encrypted": True,
            "risk_score": 8,
        })
        self.assertEqual(status, 201)

        status, updated_identity = request_json(
            "PATCH", f"/api/identities/{identity['id']}",
            {"name": "Updated Lifecycle User", "active": False},
        )
        self.assertEqual(status, 200)
        self.assertFalse(updated_identity["active"])
        status, updated_device = request_json(
            "PATCH", f"/api/devices/{device['id']}",
            {"risk_score": 42, "active": False},
        )
        self.assertEqual(status, 200)
        self.assertFalse(updated_device["active"])
        self.assertEqual(updated_device["trust_state"], "revoked")

        status, policy = request_json("POST", "/api/policies", {
            "name": "lifecycle-policy",
            "resource": "lifecycle-resource",
            "roles": ["analyst"],
            "effect": "allow",
        })
        self.assertEqual(status, 201)
        status, updated_policy = request_json(
            "PATCH", f"/api/policies/{policy['id']}",
            {"enabled": False, "name": "disabled-lifecycle-policy"},
        )
        self.assertEqual(status, 200)
        self.assertFalse(updated_policy["enabled"])
        status, deleted = request_json("DELETE", f"/api/policies/{policy['id']}")
        self.assertEqual(status, 200)
        self.assertTrue(deleted["deleted"])

        status, integrations = request_json("GET", "/api/integrations")
        self.assertEqual(status, 200)
        self.assertEqual(len(integrations["integrations"]), 4)
        self.assertTrue(all(
            item["status"] == "disconnected" and not item["connected"]
            for item in integrations["integrations"]
        ))
        self.assertEqual(
            request_json("PATCH", f"/api/identities/{identity['id']}", {
                "active": True,
            }, authenticated=False)[0],
            401,
        )

    def test_repeated_admin_login_failures_are_limited_and_alerted(self):
        def login(password):
            request = Request(
                self.base_url + "/api/auth/login",
                data=json.dumps({
                    "username": "NetworkAdmin",
                    "password": password,
                }).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urlopen(request) as response:
                    return response.status
            except HTTPError as error:
                return error.code

        for _ in range(5):
            self.assertEqual(login("incorrect administrator password"), 401)
        self.assertEqual(login("incorrect administrator password"), 429)
        headers = {"Authorization": f"Bearer {API_TOKEN}"}
        with urlopen(Request(self.base_url + "/api/auth/events", headers=headers)) as response:
            events = json.load(response)["events"]
        self.assertEqual(
            sum(event["event_type"] == "login_failed" for event in events),
            5,
        )
        with urlopen(Request(self.base_url + "/api/alerts", headers=headers)) as response:
            alerts = json.load(response)["alerts"]
        self.assertTrue(any(
            alert["rule"] == "repeated-admin-login-failures"
            for alert in alerts
        ))

    def test_configured_suricata_log_is_ingested_and_reported_connected(self):
        eve_path = Path(self.tempdir.name) / "suricata-eve.json"
        eve_path.write_text(json.dumps({
            "timestamp": "2026-12-22T10:00:00.000000+0000",
            "event_type": "alert",
            "src_ip": "192.0.2.1",
            "dest_ip": "198.51.100.1",
            "proto": "TCP",
            "alert": {
                "signature": "Authorized integration test",
                "severity": 2,
            },
        }) + "\n", encoding="utf-8")
        policy_path = Path(self.tempdir.name) / "policies.json"
        with patch.dict(os.environ, {
            "ZTN_ADMIN_USERNAME": "NetworkAdmin",
            "ZTN_ADMIN_PASSWORD": "initial admin password with length",
            "ZTN_ADMIN_EMAIL": "",
            "ZTN_SURICATA_EVE_PATH": str(eve_path),
            "ZTN_SURICATA_POLL_SECONDS": "0.1",
        }):
            server = create_server(
                host="127.0.0.1",
                port=0,
                db_path=str(Path(self.tempdir.name) / "suricata-server.db"),
                api_token=API_TOKEN,
                policy_path=str(policy_path),
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base_url = f"http://127.0.0.1:{server.server_address[1]}"
            try:
                deadline = time.monotonic() + 2
                while (
                    server.ingestor.status()["events_ingested"] == 0
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.02)
                self.assertEqual(server.ingestor.status()["events_ingested"], 1)
                headers = {"Authorization": f"Bearer {API_TOKEN}"}
                with urlopen(Request(base_url + "/api/network/events", headers=headers)) as response:
                    events = json.load(response)["events"]
                self.assertEqual(events[0]["signature"], "Authorized integration test")
                with urlopen(Request(base_url + "/api/integrations", headers=headers)) as response:
                    integrations = json.load(response)["integrations"]
                suricata = next(item for item in integrations if item["id"] == "suricata")
                self.assertTrue(suricata["connected"])
                with urlopen(Request(base_url + "/api/alerts", headers=headers)) as response:
                    alerts = json.load(response)["alerts"]
                self.assertTrue(any(
                    item["source"] == "suricata"
                    and item["rule"] == "suricata-signature-alert"
                    for item in alerts
                ))
            finally:
                server.shutdown()
                thread.join(timeout=2)
                server.server_close()
                server.service.close()

    def test_remote_suricata_ingest_uses_scoped_token_and_deduplicates(self):
        event = {
            "timestamp": "2026-12-22T10:00:00.000000+0000",
            "event_type": "alert",
            "src_ip": "192.0.2.2",
            "dest_ip": "198.51.100.2",
            "proto": "TCP",
            "alert": {
                "signature": "Remote authorized sensor test",
                "severity": 1,
            },
        }
        with patch.dict(os.environ, {
            "ZTN_ADMIN_USERNAME": "NetworkAdmin",
            "ZTN_ADMIN_PASSWORD": "initial admin password with length",
            "ZTN_ADMIN_EMAIL": "",
            "ZTN_INGEST_TOKEN": INGEST_TOKEN,
        }):
            server = create_server(
                host="127.0.0.1",
                port=0,
                db_path=str(Path(self.tempdir.name) / "remote-suricata.db"),
                api_token=API_TOKEN,
                policy_path=str(Path(self.tempdir.name) / "policies.json"),
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base_url = f"http://127.0.0.1:{server.server_address[1]}"

            def post_event(token):
                request = Request(
                    base_url + "/api/ingest/suricata",
                    data=json.dumps(event).encode(),
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {token}",
                    },
                    method="POST",
                )
                try:
                    with urlopen(request) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    return error.code, json.load(error)

            try:
                self.assertEqual(post_event(API_TOKEN)[0], 401)
                status, result = post_event(INGEST_TOKEN)
                self.assertEqual(status, 201)
                self.assertTrue(result["ingested"])
                status, duplicate = post_event(INGEST_TOKEN)
                self.assertEqual(status, 200)
                self.assertTrue(duplicate["duplicate"])
                headers = {"Authorization": f"Bearer {API_TOKEN}"}
                with urlopen(Request(base_url + "/api/network/events", headers=headers)) as response:
                    events = json.load(response)["events"]
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["source"], "suricata_http")
                with urlopen(Request(base_url + "/api/ingestion/status", headers=headers)) as response:
                    status = json.load(response)["suricata"]
                self.assertTrue(status["remote_ingest_enabled"])
                self.assertTrue(status["connected"])
            finally:
                server.shutdown()
                thread.join(timeout=2)
                server.server_close()
                server.service.close()

    def test_segment_firewall_and_role_management_api(self):
        headers = {"Authorization": f"Bearer {API_TOKEN}", "Content-Type": "application/json"}

        def request_json(method, path, payload=None):
            data = json.dumps(payload).encode() if payload is not None else None
            request = Request(self.base_url + path, data=data, headers=headers, method=method)
            with urlopen(request) as response:
                return json.load(response)

        finance = request_json(
            "POST", "/api/network/segments",
            {"department": "Finance", "cidr": "10.10.0.0/24"},
        )
        directory = request_json(
            "POST", "/api/network/segments",
            {"department": "Directory", "cidr": "10.30.0.0/24"},
        )
        identity = request_json(
            "POST", "/api/identities",
            {
                "name": "Finance Analyst",
                "email": "finance@example.test",
                "role": "analyst",
                "department": finance["department"],
            },
        )
        request_json(
            "POST", "/api/network/firewall-rules",
            {
                "name": "Directory administration",
                "source_department": "Finance",
                "destination_department": directory["department"],
                "protocol": "TCP",
                "destination_port": 389,
                "roles": ["directory_admin"],
                "effect": "allow",
            },
        )
        flow_payload = {
            "src_ip": "10.10.0.7",
            "dst_ip": "10.30.0.8",
            "protocol": "TCP",
            "dst_port": 389,
            "bytes_out": 4,
            "bytes_in": 8,
            "identity_id": identity["id"],
            "allowed": True,
        }
        denied = request_json("POST", "/api/telemetry", flow_payload)
        self.assertFalse(denied["flow"]["policy_allowed"])
        self.assertEqual(denied["alerts"][0]["rule"], "firewall-policy-mismatch")
        request_json(
            "POST", f"/api/identities/{identity['id']}/access",
            {"role": "directory_admin", "department": "Finance"},
        )
        allowed = request_json("POST", "/api/telemetry", flow_payload)
        self.assertTrue(allowed["flow"]["policy_allowed"])
        self.assertEqual(len(request_json("GET", "/api/network/segments")["segments"]), 2)
        self.assertEqual(len(request_json("GET", "/api/network/firewall-rules")["rules"]), 1)
        self.assertIn(
            "directory_admin",
            [role["name"] for role in request_json("GET", "/api/roles")["roles"]],
        )
        alerts = request_json("GET", "/api/alerts")["alerts"]
        self.assertEqual(alerts[0]["source"], "network_flow")
        request_json("POST", f"/api/alerts/{alerts[0]['id']}/ack")
        self.assertTrue(request_json("GET", "/api/alerts")["alerts"][0]["acknowledged"])

    def test_admin_registration_is_disabled_without_configured_credentials(self):
        with patch.dict(os.environ, {
            "ZTN_ADMIN_USERNAME": "",
            "ZTN_ADMIN_PASSWORD": "",
            "ZTN_ADMIN_EMAIL": "",
        }):
            server = create_server(
                host="127.0.0.1",
                port=0,
                db_path=str(Path(self.tempdir.name) / "unconfigured-admin.db"),
                api_token=API_TOKEN,
                policy_path=str(Path(self.tempdir.name) / "policies.json"),
            )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}"

        def request_json(method, path, payload=None):
            data = json.dumps(payload).encode() if payload is not None else None
            request = Request(
                base_url + path,
                data=data,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {API_TOKEN}"},
                method=method,
            )
            try:
                with urlopen(request) as response:
                    return response.status, json.load(response), response.headers
            except HTTPError as error:
                return error.code, json.load(error), error.headers

        try:
            status, state, _ = request_json("GET", "/api/auth/status")
            self.assertEqual(status, 200)
            self.assertFalse(state["configured"])
            self.assertFalse(state["authenticated"])
            self.assertEqual(request_json("GET", "/api/identities")[0], 401)
            self.assertEqual(request_json("POST", "/api/auth/setup", {})[0], 404)
            self.assertEqual(request_json("POST", "/api/auth/login", {})[0], 503)
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()
            server.service.close()

    def test_configured_admin_login_otp_reset_and_logout(self):
        with patch.dict(os.environ, {
            "ZTN_ADMIN_USERNAME": "NetworkAdmin",
            "ZTN_ADMIN_PASSWORD": "initial admin password with length",
            "ZTN_ADMIN_EMAIL": "admin@example.test",
        }):
            server = create_server(
                host="127.0.0.1",
                port=0,
                db_path=str(Path(self.tempdir.name) / "admin-auth.db"),
                api_token="",
                policy_path=str(Path(self.tempdir.name) / "policies.json"),
            )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}"
        opener = build_opener(HTTPCookieProcessor(CookieJar()))

        def request_json(method, path, payload=None):
            data = json.dumps(payload).encode() if payload is not None else None
            request = Request(
                base_url + path,
                data=data,
                headers={"Content-Type": "application/json"},
                method=method,
            )
            try:
                with opener.open(request) as response:
                    return response.status, json.load(response), response.headers
            except HTTPError as error:
                return error.code, json.load(error), error.headers

        try:
            status, state, _ = request_json("GET", "/api/auth/status")
            self.assertTrue(state["configured"])
            self.assertFalse(state["authenticated"])
            self.assertEqual(request_json("POST", "/api/auth/setup", {})[0], 404)
            self.assertEqual(request_json("GET", "/api/identities")[0], 401)
            self.assertEqual(request_json("GET", "/api/auth/account")[0], 401)
            self.assertEqual(request_json(
                "POST", "/api/auth/login",
                {"username": "NetworkAdmin", "password": "incorrect password"},
            )[0], 401)

            credentials = {
                "username": "NetworkAdmin",
                "password": "initial admin password with length",
            }
            status, _, headers = request_json("POST", "/api/auth/login", credentials)
            self.assertEqual(status, 200)
            self.assertIn("HttpOnly", headers["Set-Cookie"])
            self.assertIn("SameSite=Strict", headers["Set-Cookie"])
            self.assertEqual(request_json("GET", "/api/identities")[0], 200)
            self.assertEqual(request_json("POST", "/api/auth/logout")[0], 200)
            self.assertEqual(request_json("GET", "/api/identities")[0], 401)
            self.assertEqual(request_json("POST", "/api/auth/login", credentials)[0], 200)

            sent = {}
            with patch(
                "ztna.server._send_reset_email",
                side_effect=lambda recipient, code: sent.update(recipient=recipient, code=code),
            ):
                status, _, _ = request_json("POST", "/api/auth/forgot-password", {})
            self.assertEqual(status, 202)
            self.assertEqual(sent["recipient"], "admin@example.test")
            self.assertEqual(len(sent["code"]), 6)
            wrong_code = "000001" if sent["code"] != "000001" else "000002"
            self.assertEqual(request_json(
                "POST", "/api/auth/reset-password",
                {"otp": wrong_code, "password": "new administrator password"},
            )[0], 401)
            status, _, headers = request_json(
                "POST", "/api/auth/reset-password",
                {"otp": sent["code"], "password": "new administrator password"},
            )
            self.assertEqual(status, 200)
            self.assertIn("Max-Age=0", headers["Set-Cookie"])
            self.assertEqual(request_json("GET", "/api/identities")[0], 401)
            self.assertEqual(request_json("POST", "/api/auth/reset-password", {
                "otp": sent["code"], "password": "another administrator password",
            })[0], 410)
            self.assertEqual(request_json("POST", "/api/auth/login", credentials)[0], 401)
            self.assertEqual(request_json(
                "POST", "/api/auth/login",
                {"username": "NetworkAdmin", "password": "new administrator password"},
            )[0], 200)

            with server.reset_lock:
                server.reset_last_sent = None
            with patch(
                "ztna.server._send_reset_email",
                side_effect=lambda recipient, code: sent.update(recipient=recipient, code=code),
            ):
                self.assertEqual(request_json("POST", "/api/auth/forgot-password", {})[0], 202)
            for attempt in range(4):
                with self.subTest(attempt=attempt):
                    self.assertEqual(request_json(
                        "POST", "/api/auth/reset-password",
                        {"otp": "not-the-code", "password": "another administrator password"},
                    )[0], 401)
            self.assertEqual(request_json(
                "POST", "/api/auth/reset-password",
                {"otp": "not-the-code", "password": "another administrator password"},
            )[0], 429)
            self.assertEqual(request_json(
                "POST", "/api/auth/reset-password",
                {"otp": sent["code"], "password": "another administrator password"},
            )[0], 410)

            status, account, _ = request_json("GET", "/api/auth/account")
            self.assertEqual(status, 200)
            self.assertEqual(account["email"], "admin@example.test")
            self.assertEqual(request_json("POST", "/api/auth/update-email", {
                "email": "not-an-email",
            })[0], 400)
            status, result, _ = request_json(
                "POST", "/api/auth/update-email",
                {"email": "updated-admin@example.test"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(result["email"], "updated-admin@example.test")
            self.assertEqual(request_json(
                "POST", "/api/auth/change-password",
                {
                    "current_password": "wrong current password",
                    "new_password": "changed administrator password",
                },
            )[0], 401)
            status, _, headers = request_json(
                "POST", "/api/auth/change-password",
                {
                    "current_password": "new administrator password",
                    "new_password": "changed administrator password",
                },
            )
            self.assertEqual(status, 200)
            self.assertIn("ztna_session=", headers["Set-Cookie"])
            self.assertEqual(request_json("GET", "/api/identities")[0], 200)
            self.assertEqual(request_json("POST", "/api/auth/login", {
                "username": "NetworkAdmin",
                "password": "new administrator password",
            })[0], 401)
            audit_actions = [
                event["action"] for event in request_json("GET", "/api/audit")[1]["events"]
            ]
            self.assertIn("admin.recovery_email_updated", audit_actions)
            self.assertGreaterEqual(audit_actions.count("admin.password_reset"), 2)
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()
            server.service.close()

    def test_smtp_sender_uses_tls_and_delivers_one_time_code(self):
        smtp = MagicMock()
        smtp.__enter__.return_value = smtp
        smtp.send_message.return_value = {}
        environment = {
            "ZTN_SMTP_HOST": "mail.example.test",
            "ZTN_SMTP_PORT": "587",
            "ZTN_SMTP_FROM": "sentinel@example.test",
            "ZTN_SMTP_USERNAME": "smtp-user",
            "ZTN_SMTP_PASSWORD": "smtp-password",
            "ZTN_SMTP_STARTTLS": "true",
            "ZTN_SMTP_SSL": "false",
        }
        with patch.dict(os.environ, environment), patch(
            "ztna.server.smtplib.SMTP", return_value=smtp
        ) as smtp_constructor:
            _send_reset_email("admin@example.test", "123456")
        smtp_constructor.assert_called_once_with(
            "mail.example.test", 587, timeout=10
        )
        smtp.starttls.assert_called_once()
        smtp.login.assert_called_once_with("smtp-user", "smtp-password")
        message = smtp.send_message.call_args.args[0]
        self.assertEqual(message["To"], "admin@example.test")
        self.assertIn("123456", message.get_content())


if __name__ == "__main__":
    unittest.main()
