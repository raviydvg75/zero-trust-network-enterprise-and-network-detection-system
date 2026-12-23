import http.client
import json
import logging
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit


LOGGER = logging.getLogger("ztna.splunk")


class SplunkHECError(Exception):
    pass


class SplunkHECExporter:
    def __init__(self, storage, url, token, timeout=5):
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
        ):
            raise ValueError("Splunk HEC URL must be an HTTPS URL without credentials or query parameters")
        if parts.path in ("", "/"):
            path = "/services/collector/event"
        elif parts.path.rstrip("/").endswith("/services/collector"):
            path = f"{parts.path.rstrip('/')}/event"
        elif parts.path.rstrip("/").endswith("/services/collector/event"):
            path = parts.path.rstrip("/")
        else:
            raise ValueError("Splunk HEC URL must target /services/collector/event")
        if not token or not token.isascii() or any(char.isspace() for char in token):
            raise ValueError("Splunk HEC token must be non-empty ASCII without whitespace")
        if not 1 <= timeout <= 30:
            raise ValueError("Splunk HEC timeout must be between 1 and 30 seconds")

        self.storage = storage
        self.host = parts.hostname
        self.port = parts.port or 443
        self.path = path
        self.token = token
        self.timeout = timeout
        self.stop_event = threading.Event()
        self.status_lock = threading.Lock()
        self.last_success_monotonic = None
        self.last_delivered_at = None
        self.last_error = None
        self.thread = None

    def enqueue(self, event_type, event_id, payload):
        if not isinstance(payload, dict):
            raise ValueError("Splunk events must be JSON objects")
        stable_id = f"{event_type}:{event_id}"
        event = {
            **payload,
            "event_id": stable_id,
            "ztn_event_type": event_type,
        }
        event.setdefault("event_type", event_type)
        return self.storage.enqueue_siem_event(stable_id, event)

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(
            target=self._run, name="splunk-hec-exporter", daemon=True
        )
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=self.timeout + 1)

    def status(self):
        with self.status_lock:
            connected = (
                self.last_success_monotonic is not None
                and time.monotonic() - self.last_success_monotonic <= 300
            )
            last_error = self.last_error
            last_delivered_at = self.last_delivered_at
        summary = self.storage.siem_outbox_summary()
        if connected:
            detail = "Active · events delivered to Splunk HEC"
        elif last_error:
            detail = f"Delivery pending · {last_error}"
        else:
            detail = "Configured · waiting for the first event"
        return {
            "configured": True,
            "connected": connected,
            "pending": summary["pending"],
            "last_delivered_at": last_delivered_at or summary["last_delivered_at"],
            "last_error": last_error,
            "detail": detail,
        }

    def deliver_pending_once(self):
        delivered = 0
        for item in self.storage.pending_siem_events(limit=1):
            if self.stop_event.is_set():
                break
            try:
                self._send_event(item["payload"])
            except (OSError, ssl.SSLError, http.client.HTTPException, SplunkHECError) as exc:
                attempts = item["attempts"] + 1
                delay = min(2 ** min(attempts, 8), 300)
                retry_at = (
                    datetime.now(timezone.utc) + timedelta(seconds=delay)
                ).isoformat(timespec="seconds")
                safe_error = str(exc)[:240]
                self.storage.mark_siem_event_failed(
                    item["id"], safe_error, retry_at
                )
                with self.status_lock:
                    self.last_error = safe_error
                LOGGER.warning("Splunk HEC delivery failed: %s", safe_error)
                break
            self.storage.mark_siem_event_delivered(
                item["id"], datetime.now(timezone.utc).isoformat(timespec="seconds")
            )
            with self.status_lock:
                self.last_success_monotonic = time.monotonic()
                self.last_delivered_at = datetime.now(timezone.utc).isoformat(
                    timespec="seconds"
                )
                self.last_error = None
            delivered += 1
        return delivered

    def _send_event(self, event):
        envelope = {
            "source": "zero-trust-network-console",
            "sourcetype": "_json",
            "event": event,
        }
        body = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False)
        connection = http.client.HTTPSConnection(
            self.host,
            self.port,
            timeout=self.timeout,
            context=ssl.create_default_context(),
        )
        try:
            connection.request(
                "POST",
                self.path,
                body=body.encode("utf-8"),
                headers={
                    "Authorization": f"Splunk {self.token}",
                    "Content-Type": "application/json",
                },
            )
            response = connection.getresponse()
            response_body = response.read(4096)
            if not 200 <= response.status < 300:
                raise SplunkHECError(f"Splunk HEC returned HTTP {response.status}")
            try:
                acknowledgement = json.loads(response_body)
            except (TypeError, ValueError) as exc:
                raise SplunkHECError("Splunk HEC returned an invalid acknowledgement") from exc
            if not isinstance(acknowledgement, dict) or acknowledgement.get("code") != 0:
                raise SplunkHECError("Splunk HEC rejected the event")
        finally:
            connection.close()

    def _run(self):
        while not self.stop_event.is_set():
            delivered = self.deliver_pending_once()
            if not delivered:
                self.stop_event.wait(1)
