import hashlib
import hmac
import json
import logging
import os
import secrets
import smtplib
import sqlite3
import ssl
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .service import NotFoundError, ZTNAService
from .splunk import SplunkHECExporter
from .suricata import SuricataEveIngestor, normalize_eve_event

ROOT = Path(__file__).resolve().parent.parent
MAX_BODY_BYTES = 1_048_576
SESSION_COOKIE = "ztna_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
RESET_OTP_TTL_SECONDS = 10 * 60
RESET_OTP_COOLDOWN_SECONDS = 60
LOGIN_FAILURE_LIMIT = 5
LOGIN_WINDOW_SECONDS = 5 * 60
LOGGER = logging.getLogger("ztna")


class ZTNHTTPServer(ThreadingHTTPServer):
    def server_close(self):
        ingestor = getattr(self, "ingestor", None)
        if ingestor is not None:
            ingestor.stop()
        exporter = getattr(self, "splunk_exporter", None)
        if exporter is not None:
            exporter.stop()
        super().server_close()


class EmailConfigurationError(Exception):
    pass


def _send_reset_email(recipient, otp):
    host = os.environ.get("ZTN_SMTP_HOST", "").strip()
    sender = os.environ.get("ZTN_SMTP_FROM", "").strip()
    use_ssl = os.environ.get("ZTN_SMTP_SSL", "").lower() in ("1", "true", "yes")
    starttls_setting = os.environ.get("ZTN_SMTP_STARTTLS")
    starttls = (
        not use_ssl if starttls_setting is None
        else starttls_setting.lower() in ("1", "true", "yes")
    )
    username = os.environ.get("ZTN_SMTP_USERNAME", "")
    password = os.environ.get("ZTN_SMTP_PASSWORD", "")
    if not host or not sender:
        raise EmailConfigurationError("mail delivery is not configured")
    if bool(username) != bool(password):
        raise EmailConfigurationError("both SMTP username and password must be configured")
    if use_ssl and starttls:
        raise EmailConfigurationError("configure SMTP SSL or STARTTLS, not both")
    try:
        port = int(os.environ.get("ZTN_SMTP_PORT", "465" if use_ssl else "587"))
    except ValueError as exc:
        raise EmailConfigurationError("SMTP port must be a valid integer") from exc
    if not 1 <= port <= 65535:
        raise EmailConfigurationError("SMTP port must be between 1 and 65535")

    message = EmailMessage()
    message["Subject"] = "Sentinel Zero administrator password reset"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        f"Your Sentinel Zero password reset code is {otp}.\n\n"
        "The code expires in 10 minutes and can be used once. "
        "If you did not request this, you can ignore this message."
    )
    context = ssl.create_default_context()
    if use_ssl:
        connection = smtplib.SMTP_SSL(host, port, timeout=10, context=context)
    else:
        connection = smtplib.SMTP(host, port, timeout=10)
    with connection as smtp:
        if starttls:
            smtp.starttls(context=context)
        if username:
            smtp.login(username, password)
        refused = smtp.send_message(message)
        if refused:
            raise smtplib.SMTPRecipientsRefused(refused)


class Handler(BaseHTTPRequestHandler):
    server_version = "ZTNA-MVP"
    sys_version = ""

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'none'; form-action 'self'",
        )
        if getattr(self.server, "secure_cookie", False):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        super().end_headers()

    def _json(self, status, value, headers=None):
        encoded = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        for name, header_value in (headers or {}).items():
            self.send_header(name, header_value)
        self.end_headers()
        self.wfile.write(encoded)

    def _body(self):
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise ValueError("Content-Type must be application/json")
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

    def _session_id(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _session_is_valid(self):
        session_id = self._session_id()
        if not session_id:
            return False
        now = time.monotonic()
        with self.server.session_lock:
            expires_at = self.server.sessions.get(session_id)
            if expires_at is None:
                return False
            if expires_at <= now:
                del self.server.sessions[session_id]
                return False
        return True

    def _authorized(self):
        if not self.server.service.admin_exists():
            return False
        token = self.server.api_token
        if token:
            supplied = self.headers.get("Authorization", "")
            expected = f"Bearer {token}"
            if hmac.compare_digest(supplied, expected):
                return True
        return self._session_is_valid()

    def _require_authorized(self):
        if not self._authorized():
            self._json(401, {"error": "administrator sign-in required"})
            return False
        return True

    def _require_ingest_authorized(self):
        token = self.server.ingest_token
        if not token:
            self._json(503, {"error": "remote log ingestion is not configured"})
            return False
        if not hmac.compare_digest(
            self.headers.get("Authorization", ""),
            f"Bearer {token}",
        ):
            self._json(401, {"error": "valid ingestion token required"})
            return False
        return True

    def _ingestion_status(self):
        service = self.server.service
        ingestor = getattr(self.server, "ingestor", None)
        local = ingestor.status() if ingestor else {}
        local_summary = service.storage.network_ingestion_summary("suricata_file")
        remote = service.storage.network_ingestion_summary("suricata_http")
        remote_last = remote["last_event_at"]
        remote_connected = False
        if self.server.ingest_token and remote_last:
            try:
                last_seen = datetime.fromisoformat(remote_last)
                age = (datetime.now(timezone.utc) - last_seen).total_seconds()
                remote_connected = 0 <= age <= 300
            except ValueError:
                remote_connected = False
        connected = bool(local.get("connected") or remote_connected)
        configured = bool(local.get("configured") or self.server.ingest_token)
        latest_event = max(
            (
                value for value in (
                    local_summary["last_event_at"], remote_last
                ) if value
            ),
            default=None,
        )
        if connected:
            last_error = None
        elif local.get("last_error"):
            last_error = local["last_error"]
        elif configured:
            last_error = "Waiting for recent authenticated Suricata events"
        else:
            last_error = "Suricata EVE ingestion is not configured"
        return {
            "configured": configured,
            "connected": connected,
            "running": bool(local.get("running")),
            "last_read_at": local.get("last_read_at") or remote_last,
            "last_event_at": latest_event,
            "events_ingested": int(local_summary["events"]) + int(remote["events"]),
            "invalid_lines": int(local.get("invalid_lines", 0)),
            "remote_ingest_enabled": bool(self.server.ingest_token),
            "last_error": last_error,
        }

    def _create_session(self, username):
        session_id = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self.server.session_lock:
            expired = [
                key for key, expires_at in self.server.sessions.items()
                if expires_at <= now
            ]
            for key in expired:
                del self.server.sessions[key]
            self.server.sessions[session_id] = now + SESSION_TTL_SECONDS
        cookie = (
            f"{SESSION_COOKIE}={session_id}; Max-Age={SESSION_TTL_SECONDS}; "
            "Path=/; HttpOnly; SameSite=Strict"
        )
        if self.server.secure_cookie:
            cookie += "; Secure"
        return cookie

    def _expire_session(self):
        session_id = self._session_id()
        if session_id:
            with self.server.session_lock:
                self.server.sessions.pop(session_id, None)
        cookie = f"{SESSION_COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"
        if self.server.secure_cookie:
            cookie += "; Secure"
        return cookie

    def _expire_all_sessions(self):
        with self.server.session_lock:
            self.server.sessions.clear()

    def do_GET(self):
        try:
            self._handle_get()
        except sqlite3.Error:
            LOGGER.exception("database error during GET %s", urlsplit(self.path).path)
            self._json(500, {"error": "database operation failed"})

    def _handle_get(self):
        path = urlsplit(self.path).path
        if path == "/api/health":
            self._json(200, {"status": "ok", "service": "ztna-mvp"})
            return
        if path == "/api/auth/status":
            admin = self.server.service.storage.get_admin()
            self._json(200, {
                "configured": admin is not None,
                "authenticated": admin is not None and self._session_is_valid(),
                "password_reset_available": bool(
                    admin and admin["email"]
                    and os.environ.get("ZTN_SMTP_HOST")
                    and os.environ.get("ZTN_SMTP_FROM")
                ),
            })
            return
        if path.startswith("/api/") and not self._require_authorized():
            return
        service = self.server.service
        if path == "/":
            content = (ROOT / "static" / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)
        elif path == "/api/auth/account":
            admin = service.storage.get_admin()
            self._json(200, {"username": admin["username"], "email": admin["email"]})
        elif path == "/api/summary":
            self._json(200, service.summary())
        elif path == "/api/policies":
            self._json(200, service.get_policies())
        elif path == "/api/auth/events":
            self._json(200, {"events": service.list_auth_events()})
        elif path == "/api/integrations":
            status = self._ingestion_status()
            exporter = getattr(self.server, "splunk_exporter", None)
            self._json(200, {"integrations": service.list_integrations(
                status, exporter.status() if exporter is not None else None
            )})
        elif path == "/api/ingestion/status":
            self._json(200, {"suricata": self._ingestion_status()})
        elif path == "/api/network/events":
            self._json(200, {"events": service.list_network_events()})
        elif path == "/api/roles":
            self._json(200, {"roles": service.list_roles()})
        elif path == "/api/network/segments":
            self._json(200, {"segments": service.list_network_segments()})
        elif path == "/api/network/firewall-rules":
            self._json(200, {"rules": service.list_firewall_rules()})
        elif path == "/api/identities":
            self._json(200, {"identities": service.list_identities()})
        elif path == "/api/devices":
            self._json(200, {"devices": service.list_devices()})
        elif path == "/api/flows":
            self._json(200, {"flows": service.list_flows()})
        elif path == "/api/decisions":
            self._json(200, {"decisions": service.list_decisions()})
        elif path == "/api/alerts":
            self._json(200, {"alerts": service.list_alerts()})
        elif path == "/api/audit":
            self._json(200, {"events": service.list_audit()})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        try:
            self._handle_post()
        except sqlite3.Error:
            LOGGER.exception("database error during POST %s", urlsplit(self.path).path)
            self._json(500, {"error": "database operation failed"})

    def _handle_post(self):
        path = urlsplit(self.path).path
        service = self.server.service
        if path == "/api/ingest/suricata":
            if not self._require_ingest_authorized():
                return
            try:
                body = self._body()
                serialized = json.dumps(
                    body, sort_keys=True, separators=(",", ":"), allow_nan=False
                ).encode("utf-8")
                source_id = hashlib.sha256(b"suricata_http:" + serialized).hexdigest()
                event = normalize_eve_event(
                    body, source_id, source="suricata_http"
                )
                if event is None:
                    self._json(400, {"error": "event must contain a valid event_type"})
                    return
                result = service.record_network_event(event)
                self._json(
                    201 if result["inserted"] else 200,
                    {
                        "ingested": result["inserted"],
                        "duplicate": not result["inserted"],
                        "event_id": event["id"] if result["inserted"] else None,
                        "alerts_created": len(result["alerts"]),
                    },
                )
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            return

        if path == "/api/auth/setup":
            self._json(404, {"error": "administrator registration is disabled"})
            return

        if path == "/api/auth/login":
            try:
                body = self._body()
                if not service.admin_exists():
                    self._json(503, {"error": "administrator credentials are not configured"})
                    return
                remote_addr = self.client_address[0]
                with self.server.login_lock:
                    failures = service.storage.count_recent_login_failures(
                        remote_addr, time.time() - LOGIN_WINDOW_SECONDS
                    )
                    if failures >= LOGIN_FAILURE_LIMIT:
                        service.record_admin_auth_event(
                            "login_rate_limited", False, remote_addr
                        )
                        self._json(
                            429,
                            {"error": "too many sign-in attempts; try again later"},
                            {"Retry-After": str(LOGIN_WINDOW_SECONDS)},
                        )
                        return
                    if not service.authenticate_admin(
                        body.get("username"), body.get("password")
                    ):
                        service.record_admin_auth_event(
                            "login_failed", False, remote_addr
                        )
                        self._json(401, {"error": "invalid administrator username or password"})
                        return
                    service.record_admin_auth_event("login_success", True, remote_addr)
                admin = service.storage.get_admin()
                self._json(
                    200,
                    {"authenticated": True, "username": admin["username"]},
                    {"Set-Cookie": self._create_session(admin["username"])},
                )
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            return

        if path == "/api/auth/forgot-password":
            admin = service.storage.get_admin()
            if not admin or not admin["email"]:
                self._json(503, {"error": "administrator email is not configured"})
                return
            now = time.monotonic()
            with self.server.reset_lock:
                if (
                    self.server.reset_last_sent is not None
                    and now - self.server.reset_last_sent < RESET_OTP_COOLDOWN_SECONDS
                ):
                    self._json(429, {"error": "wait before requesting another reset code"})
                    return
                self.server.reset_last_sent = now
            otp = f"{secrets.randbelow(1_000_000):06d}"
            try:
                _send_reset_email(admin["email"], otp)
            except (EmailConfigurationError, OSError, smtplib.SMTPException, ValueError):
                self._json(503, {"error": "could not send the password reset email"})
                return
            salt = secrets.token_bytes(16)
            digest = hashlib.sha256(salt + otp.encode("ascii")).digest()
            with self.server.reset_lock:
                self.server.reset_state = {
                    "salt": salt,
                    "digest": digest,
                    "expires_at": now + RESET_OTP_TTL_SECONDS,
                    "attempts": 0,
                }
            self._json(202, {"message": "If email reset is configured, a code was sent to the administrator address."})
            return

        if path == "/api/auth/reset-password":
            try:
                body = self._body()
                otp = body.get("otp")
                new_password = body.get("password")
                if (
                    not isinstance(new_password, str)
                    or not 12 <= len(new_password) <= 256
                ):
                    self._json(400, {"error": "password must be between 12 and 256 characters"})
                    return
                now = time.monotonic()
                with self.server.reset_lock:
                    reset = self.server.reset_state
                    if not reset or reset["expires_at"] <= now:
                        self.server.reset_state = None
                        self._json(410, {"error": "reset code expired or unavailable"})
                        return
                    if reset["attempts"] >= 5:
                        self.server.reset_state = None
                        self._json(429, {"error": "too many invalid reset code attempts"})
                        return
                    valid_code = (
                        isinstance(otp, str)
                        and len(otp) == 6
                        and otp.isascii()
                        and otp.isdigit()
                        and hmac.compare_digest(
                            hashlib.sha256(reset["salt"] + otp.encode("ascii")).digest(),
                            reset["digest"],
                        )
                    )
                    if not valid_code:
                        reset["attempts"] += 1
                        if reset["attempts"] >= 5:
                            self.server.reset_state = None
                            self._json(429, {"error": "too many invalid reset code attempts"})
                            return
                        self._json(401, {"error": "invalid reset code"})
                        return
                    self.server.reset_state = None
                service.reset_admin_password(new_password)
                self._expire_all_sessions()
                self._json(
                    200,
                    {"password_reset": True},
                    {"Set-Cookie": self._expire_session()},
                )
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            return

        if path == "/api/auth/logout":
            if not self._require_authorized():
                return
            service.record_admin_auth_event("logout", True, self.client_address[0])
            self._json(200, {"authenticated": False}, {"Set-Cookie": self._expire_session()})
            return

        if path == "/api/auth/update-email":
            if not self._require_authorized():
                return
            try:
                body = self._body()
                email = service.update_admin_email(body.get("email"))
                self._json(200, {"email": email})
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            return

        if path == "/api/auth/change-password":
            if not self._require_authorized():
                return
            try:
                body = self._body()
                admin = service.storage.get_admin()
                if not service.authenticate_admin(
                    admin["username"], body.get("current_password")
                ):
                    self._json(401, {"error": "current password is incorrect"})
                    return
                service.reset_admin_password(body.get("new_password"))
                self._expire_all_sessions()
                self._json(
                    200,
                    {"password_changed": True},
                    {"Set-Cookie": self._create_session(admin["username"])},
                )
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            return

        if not self._require_authorized():
            return
        if path.startswith("/api/alerts/") and path.endswith("/ack"):
            alert_id = path.removeprefix("/api/alerts/").removesuffix("/ack").strip("/")
            if not alert_id or "/" in alert_id:
                self._json(404, {"error": "not found"})
            else:
                try:
                    self._json(200, service.acknowledge_alert(alert_id))
                except NotFoundError as exc:
                    self._json(404, {"error": str(exc)})
            return
        try:
            body = self._body()
            if path == "/api/identities":
                self._json(201, service.create_identity(body))
            elif path == "/api/policies":
                self._json(201, service.create_access_policy(body))
            elif path == "/api/network/segments":
                self._json(201, service.create_network_segment(body))
            elif path == "/api/network/firewall-rules":
                self._json(201, service.create_firewall_rule(body))
            elif path.startswith("/api/identities/") and path.endswith("/access"):
                identity_id = path.removeprefix("/api/identities/").removesuffix("/access").strip("/")
                if not identity_id or "/" in identity_id:
                    self._json(404, {"error": "not found"})
                else:
                    self._json(200, service.update_identity_access(identity_id, body))
            elif path == "/api/devices":
                self._json(201, service.create_device(body))
            elif path == "/api/access/decisions":
                self._json(200, service.decide_access(body))
            elif path == "/api/telemetry":
                self._json(201, service.ingest_telemetry(body))
            else:
                self._json(404, {"error": "not found"})
        except NotFoundError as exc:
            self._json(404, {"error": str(exc)})
        except ValueError as exc:
            self._json(400, {"error": str(exc)})

    def do_PATCH(self):
        path = urlsplit(self.path).path
        if not self._require_authorized():
            return
        try:
            body = self._body()
            if path.startswith("/api/identities/"):
                identity_id = path.removeprefix("/api/identities/").strip("/")
                if not identity_id or "/" in identity_id:
                    self._json(404, {"error": "not found"})
                else:
                    self._json(200, self.server.service.update_identity(identity_id, body))
            elif path.startswith("/api/devices/"):
                device_id = path.removeprefix("/api/devices/").strip("/")
                if not device_id or "/" in device_id:
                    self._json(404, {"error": "not found"})
                else:
                    self._json(200, self.server.service.update_device(device_id, body))
            elif path.startswith("/api/policies/"):
                policy_id = path.removeprefix("/api/policies/").strip("/")
                if not policy_id or "/" in policy_id:
                    self._json(404, {"error": "not found"})
                else:
                    self._json(
                        200,
                        self.server.service.update_access_policy(policy_id, body),
                    )
            else:
                self._json(404, {"error": "not found"})
        except NotFoundError as exc:
            self._json(404, {"error": str(exc)})
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
        except sqlite3.Error:
            LOGGER.exception("database error during PATCH %s", urlsplit(self.path).path)
            self._json(500, {"error": "database operation failed"})

    def do_DELETE(self):
        path = urlsplit(self.path).path
        if not self._require_authorized():
            return
        if path.startswith("/api/policies/"):
            policy_id = path.removeprefix("/api/policies/").strip("/")
            if not policy_id or "/" in policy_id:
                self._json(404, {"error": "not found"})
                return
            try:
                self._json(200, self.server.service.delete_access_policy(policy_id))
            except NotFoundError as exc:
                self._json(404, {"error": str(exc)})
            except sqlite3.Error:
                LOGGER.exception("database error during DELETE %s", path)
                self._json(500, {"error": "database operation failed"})
            return
        self._json(404, {"error": "not found"})

    def log_message(self, format_string, *args):
        LOGGER.warning(
            json.dumps({
                "event": "http.message",
                "client_ip": self.client_address[0],
                "method": self.command,
                "path": urlsplit(self.path).path,
            }, separators=(",", ":")),
        )

    def log_request(self, code="-", size="-"):
        LOGGER.info(json.dumps({
            "event": "http.request",
            "client_ip": self.client_address[0],
            "method": self.command,
            "path": urlsplit(self.path).path,
            "status": int(code) if str(code).isdigit() else str(code),
            "bytes": int(size) if str(size).isdigit() else None,
        }, separators=(",", ":")))


def _is_loopback(host):
    if host.lower() == "localhost":
        return True
    try:
        from ipaddress import ip_address
        return ip_address(host).is_loopback
    except ValueError:
        return False


def create_server(host=None, port=None, db_path=None, api_token=None, policy_path=None):
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    host = host or os.environ.get("ZTN_HOST") or (
        "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1"
    )
    port_value = port if port is not None else os.environ.get(
        "ZTN_PORT", os.environ.get("PORT", "8080")
    )
    port = int(port_value)
    db_path = db_path or os.environ.get("ZTN_DB_PATH", str(ROOT / "data" / "ztna.db"))
    api_token = api_token if api_token is not None else os.environ.get("ZTN_API_TOKEN", "")
    ingest_token = os.environ.get("ZTN_INGEST_TOKEN", "")
    splunk_url = os.environ.get("ZTN_SPLUNK_HEC_URL", "").strip()
    splunk_token = os.environ.get("ZTN_SPLUNK_HEC_TOKEN", "").strip()
    policy_path = policy_path or os.environ.get(
        "ZTN_POLICY_PATH", str(ROOT / "config" / "policies.json")
    )
    if api_token and (not api_token.isascii() or any(char.isspace() for char in api_token)):
        raise ValueError("ZTN_API_TOKEN must contain only non-whitespace ASCII characters")
    if api_token and len(api_token) < 32:
        raise ValueError("ZTN_API_TOKEN must contain at least 32 characters when configured")
    if ingest_token and (
        not ingest_token.isascii()
        or any(char.isspace() for char in ingest_token)
        or len(ingest_token) < 32
    ):
        raise ValueError(
            "ZTN_INGEST_TOKEN must contain at least 32 non-whitespace ASCII characters when configured"
        )
    if bool(splunk_url) != bool(splunk_token):
        raise ValueError(
            "configure ZTN_SPLUNK_HEC_URL and ZTN_SPLUNK_HEC_TOKEN together"
        )
    if not _is_loopback(host) and len(api_token) < 32:
        raise ValueError(
            "ZTN_API_TOKEN must contain at least 32 characters when binding to a non-loopback address"
        )
    secure_cookie = os.environ.get("ZTN_COOKIE_SECURE", "").lower() in (
        "1", "true", "yes"
    )
    if not _is_loopback(host) and not secure_cookie:
        raise ValueError(
            "set ZTN_COOKIE_SECURE=1 when binding to a non-loopback address behind HTTPS"
        )
    threshold = int(os.environ.get("ZTN_EGRESS_ALERT_BYTES", "100000000"))
    service = ZTNAService(db_path, policy_path, threshold)
    try:
        splunk_exporter = (
            SplunkHECExporter(service.storage, splunk_url, splunk_token)
            if splunk_url
            else None
        )
        admin_config = {
            "username": os.environ.get("ZTN_ADMIN_USERNAME", ""),
            "password": os.environ.get("ZTN_ADMIN_PASSWORD", ""),
            "email": os.environ.get("ZTN_ADMIN_EMAIL", ""),
        }
        has_username = bool(admin_config["username"])
        has_password = bool(admin_config["password"])
        if has_username != has_password or (admin_config["email"] and not has_username):
            raise ValueError(
                "configure ZTN_ADMIN_USERNAME and ZTN_ADMIN_PASSWORD together; "
                "ZTN_ADMIN_EMAIL is optional"
            )
        if has_username:
            service.initialize_admin(
                admin_config["username"],
                admin_config["password"],
                admin_config["email"] or None,
            )
        http_server = ZTNHTTPServer((host, port), Handler)
    except Exception:
        service.close()
        raise
    http_server.service = service
    http_server.splunk_exporter = splunk_exporter
    service.set_siem_exporter(splunk_exporter)
    http_server.api_token = api_token
    http_server.ingest_token = ingest_token
    http_server.sessions = {}
    http_server.session_lock = threading.Lock()
    http_server.login_lock = threading.Lock()
    http_server.reset_lock = threading.Lock()
    http_server.reset_state = None
    http_server.reset_last_sent = None
    http_server.secure_cookie = secure_cookie
    http_server.ingestor = None
    if splunk_exporter is not None:
        splunk_exporter.start()
    suricata_path = os.environ.get("ZTN_SURICATA_EVE_PATH", "").strip()
    if suricata_path:
        try:
            poll_interval = float(os.environ.get("ZTN_SURICATA_POLL_SECONDS", "2"))
            http_server.ingestor = SuricataEveIngestor(
                service, suricata_path, poll_interval
            )
        except ValueError:
            http_server.server_close()
            service.close()
            raise
        http_server.ingestor.start()
    return http_server
