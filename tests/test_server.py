import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from ztna.server import create_server


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        policy_path = Path(self.tempdir.name) / "policies.json"
        policy_path.write_text(
            json.dumps({"max_device_risk_score": 40, "rules": []}), encoding="utf-8"
        )
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=str(Path(self.tempdir.name) / "test.db"),
            api_token="test-token",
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
            self.assertIn(b"Zero Trust Network Console", response.read())
        with self.assertRaises(HTTPError) as error:
            urlopen(self.base_url + "/api/health")
        self.assertEqual(error.exception.code, 401)
        health_request = Request(
            self.base_url + "/api/health",
            headers={"Authorization": "Bearer test-token"},
        )
        with urlopen(health_request) as response:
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

        request.add_header("Authorization", "Bearer test-token")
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


if __name__ == "__main__":
    unittest.main()
