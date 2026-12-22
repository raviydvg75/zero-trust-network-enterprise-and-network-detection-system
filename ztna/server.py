import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .service import NotFoundError, ZTNAService

ROOT = Path(__file__).resolve().parent.parent
MAX_BODY_BYTES = 1_048_576


class Handler(BaseHTTPRequestHandler):
    server_version = "ZTNA-MVP"
    sys_version = ""

    def _json(self, status, value):
        encoded = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _body(self):
        raw_length = self.headers.get("Content-Length", "")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("Content-Length must be a valid integer") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("request body exceeds 1 MiB limit")
        try:
            body = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("request body must contain valid JSON") from exc
        if not isinstance(body, dict):
            raise ValueError("request body must be a JSON object")
        return body

    def _authorized(self):
        token = self.server.api_token
        if not token:
            return True
        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {token}"
        return hmac.compare_digest(supplied, expected)

    def _require_authorized(self):
        if not self._authorized():
            self._json(401, {"error": "valid bearer token required"})
            return False
        return True

    def do_GET(self):
        path = urlsplit(self.path).path
        if path.startswith("/api/") and not self._require_authorized():
            return
        service = self.server.service
        if path == "/":
            content = (ROOT / "static" / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(content)
        elif path == "/api/health":
            self._json(200, {"status": "ok", "service": "ztna-mvp"})
        elif path == "/api/summary":
            self._json(200, service.summary())
        elif path == "/api/policies":
            self._json(200, service.policies)
        elif path == "/api/identities":
            self._json(200, {"identities": service.list_identities()})
        elif path == "/api/devices":
            self._json(200, {"devices": service.list_devices()})
        elif path == "/api/alerts":
            self._json(200, {"alerts": service.list_alerts()})
        elif path == "/api/audit":
            self._json(200, {"events": service.list_audit()})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if not self._require_authorized():
            return
        path = urlsplit(self.path).path
        service = self.server.service
        try:
            body = self._body()
            if path == "/api/identities":
                self._json(201, service.create_identity(body))
            elif path == "/api/devices":
                self._json(201, service.create_device(body))
            elif path == "/api/access/decisions":
                self._json(200, service.decide_access(body))
            elif path == "/api/telemetry":
                self._json(201, service.ingest_telemetry(body))
            elif path.startswith("/api/alerts/") and path.endswith("/ack"):
                alert_id = path.removeprefix("/api/alerts/").removesuffix("/ack").strip("/")
                if not alert_id or "/" in alert_id:
                    self._json(404, {"error": "not found"})
                else:
                    self._json(200, service.acknowledge_alert(alert_id))
            else:
                self._json(404, {"error": "not found"})
        except NotFoundError as exc:
            self._json(404, {"error": str(exc)})
        except ValueError as exc:
            self._json(400, {"error": str(exc)})

    def log_message(self, format_string, *args):
        super().log_message(format_string, *args)


def _is_loopback(host):
    if host.lower() == "localhost":
        return True
    try:
        from ipaddress import ip_address
        return ip_address(host).is_loopback
    except ValueError:
        return False


def create_server(host=None, port=None, db_path=None, api_token=None, policy_path=None):
    host = host or os.environ.get("ZTN_HOST", "127.0.0.1")
    port = int(port if port is not None else os.environ.get("ZTN_PORT", "8080"))
    db_path = db_path or os.environ.get("ZTN_DB_PATH", str(ROOT / "data" / "ztna.db"))
    api_token = api_token if api_token is not None else os.environ.get("ZTN_API_TOKEN", "")
    policy_path = policy_path or os.environ.get(
        "ZTN_POLICY_PATH", str(ROOT / "config" / "policies.json")
    )
    if api_token and (not api_token.isascii() or any(char.isspace() for char in api_token)):
        raise ValueError("ZTN_API_TOKEN must contain only non-whitespace ASCII characters")
    if not _is_loopback(host) and len(api_token) < 32:
        raise ValueError(
            "ZTN_API_TOKEN must contain at least 32 characters when binding to a non-loopback address"
        )
    threshold = int(os.environ.get("ZTN_EGRESS_ALERT_BYTES", "100000000"))
    service = ZTNAService(db_path, policy_path, threshold)
    try:
        http_server = ThreadingHTTPServer((host, port), Handler)
    except Exception:
        service.close()
        raise
    http_server.service = service
    http_server.api_token = api_token
    return http_server
