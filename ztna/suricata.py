import hashlib
import ipaddress
import json
import logging
import math
import os
import sqlite3
import stat
import threading
import uuid
from pathlib import Path

from .storage import utc_now


LOGGER = logging.getLogger("ztna.suricata")
MAX_EVE_LINE_BYTES = 1_048_576


def _text(value, limit):
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _integer(value, minimum=0, maximum=2**63 - 1):
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if minimum <= value <= maximum else None


def _ip_address(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def normalize_eve_event(event, source_id, source="suricata_file"):
    if not isinstance(event, dict):
        return None
    event_type = _text(event.get("event_type"), 64)
    if event_type is None:
        return None
    alert = event.get("alert")
    alert = alert if isinstance(alert, dict) else {}
    anomaly = event.get("anomaly")
    anomaly = anomaly if isinstance(anomaly, dict) else {}
    flow = event.get("flow")
    flow = flow if isinstance(flow, dict) else {}
    severity = _integer(alert.get("severity"), 1, 255)
    if severity is None:
        severity = _integer(anomaly.get("severity"), 1, 255)
    return {
        "id": uuid.uuid4().hex,
        "source_id": source_id,
        "source": source,
        "event_type": event_type,
        "event_time": _text(event.get("timestamp"), 64),
        "src_ip": _ip_address(event.get("src_ip")),
        "dest_ip": _ip_address(event.get("dest_ip")),
        "src_port": _integer(event.get("src_port"), 0, 65535),
        "dest_port": _integer(event.get("dest_port"), 0, 65535),
        "protocol": _text(event.get("proto"), 32),
        "app_protocol": _text(event.get("app_proto"), 64),
        "signature": _text(alert.get("signature"), 500)
        or _text(anomaly.get("type"), 500),
        "category": _text(alert.get("category"), 200)
        or _text(anomaly.get("type"), 200),
        "severity": severity,
        "bytes_toserver": _integer(flow.get("bytes_toserver")),
        "bytes_toclient": _integer(flow.get("bytes_toclient")),
        "created_at": utc_now(),
    }


def _cursor_fingerprint(stream, offset):
    start = max(0, offset - 4096)
    stream.seek(start)
    return hashlib.sha256(stream.read(offset - start)).hexdigest()


class SuricataEveIngestor:
    def __init__(self, service, path, poll_interval=2):
        if not isinstance(path, str) or not path.strip():
            raise ValueError("Suricata EVE path must be a non-empty string")
        if (
            isinstance(poll_interval, bool)
            or not isinstance(poll_interval, (int, float))
            or not math.isfinite(poll_interval)
            or not 0.1 <= poll_interval <= 300
        ):
            raise ValueError("Suricata poll interval must be between 0.1 and 300 seconds")
        self.service = service
        self.path = Path(path).expanduser().resolve()
        cursor_key = hashlib.sha256(str(self.path).encode("utf-8")).hexdigest()[:24]
        self.cursor_key = f"suricata_eve_cursor_{cursor_key}"
        self.poll_interval = poll_interval
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
        self._status = {
            "configured": True,
            "connected": False,
            "running": False,
            "last_read_at": None,
            "last_event_at": None,
            "events_ingested": 0,
            "invalid_lines": 0,
            "last_error": "Waiting for the configured EVE log",
        }

    def start(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._status["running"] = True
            self._thread = threading.Thread(
                target=self._run,
                name="suricata-eve-ingestor",
                daemon=True,
            )
            self._thread.start()

    def stop(self):
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=max(1, self.poll_interval + 1))

    def status(self):
        with self._lock:
            return dict(self._status)

    def _set_status(self, **updates):
        with self._lock:
            self._status.update(updates)

    def _run(self):
        while not self._stop.is_set():
            try:
                self.poll_once()
            except (OSError, sqlite3.Error, ValueError):
                LOGGER.exception("Suricata EVE ingestion failed")
                self._set_status(
                    connected=False,
                    last_read_at=utc_now(),
                    last_error="Could not read or process the configured EVE log",
                )
            self._stop.wait(self.poll_interval)
        self._set_status(running=False)

    def poll_once(self):
        file_stat = self.path.stat()
        if not stat.S_ISREG(file_stat.st_mode) or not os.access(self.path, os.R_OK):
            raise OSError("configured Suricata EVE source is not a readable regular file")

        cursor_raw = self.service.storage.get_system_config(self.cursor_key)
        try:
            cursor = json.loads(cursor_raw) if cursor_raw else {}
        except json.JSONDecodeError:
            cursor = {}
        if not isinstance(cursor, dict):
            cursor = {}
        if (
            cursor.get("device") != file_stat.st_dev
            or cursor.get("inode") != file_stat.st_ino
            or not isinstance(cursor.get("offset"), int)
            or cursor["offset"] < 0
            or file_stat.st_size < cursor["offset"]
        ):
            offset = 0
        else:
            offset = cursor["offset"]

        ingested = 0
        invalid_lines = 0
        alerts_created = 0
        last_event_at = None
        with self.path.open("rb") as stream:
            opened_stat = os.fstat(stream.fileno())
            if (
                opened_stat.st_dev != file_stat.st_dev
                or opened_stat.st_ino != file_stat.st_ino
            ):
                raise OSError("configured Suricata EVE source rotated during read")
            if offset and (
                not isinstance(cursor.get("fingerprint"), str)
                or _cursor_fingerprint(stream, offset) != cursor["fingerprint"]
            ):
                offset = 0
            stream.seek(offset)
            while True:
                line_offset = stream.tell()
                raw_line = stream.readline(MAX_EVE_LINE_BYTES + 1)
                if not raw_line:
                    break
                if len(raw_line) > MAX_EVE_LINE_BYTES:
                    while raw_line and not raw_line.endswith(b"\n"):
                        raw_line = stream.readline(MAX_EVE_LINE_BYTES + 1)
                    if not raw_line:
                        stream.seek(line_offset)
                        break
                    invalid_lines += 1
                    continue
                if not raw_line.endswith(b"\n"):
                    stream.seek(line_offset)
                    break
                try:
                    record = json.loads(raw_line)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    invalid_lines += 1
                    continue
                source_id = hashlib.sha256(
                    f"{file_stat.st_dev}:{file_stat.st_ino}:{line_offset}:".encode("ascii")
                    + raw_line
                ).hexdigest()
                event = normalize_eve_event(record, source_id)
                if event is None:
                    invalid_lines += 1
                    continue
                result = self.service.record_network_event(event)
                if result["inserted"]:
                    ingested += 1
                    alerts_created += len(result["alerts"])
                    last_event_at = event["event_time"] or event["created_at"]
            new_offset = stream.tell()
            fingerprint = _cursor_fingerprint(stream, new_offset)

        self.service.storage.set_system_config(
            self.cursor_key,
            json.dumps({
                "device": file_stat.st_dev,
                "inode": file_stat.st_ino,
                "offset": new_offset,
                "fingerprint": fingerprint,
            }, separators=(",", ":")),
            utc_now(),
        )
        if ingested:
            self.service.storage.add_audit(
                "network.suricata_batch_ingested",
                {"events": ingested, "alerts": alerts_created},
            )
        with self._lock:
            self._status.update({
                "connected": True,
                "last_read_at": utc_now(),
                "last_error": None,
                "events_ingested": self._status["events_ingested"] + ingested,
                "invalid_lines": self._status["invalid_lines"] + invalid_lines,
            })
            if last_event_at is not None:
                self._status["last_event_at"] = last_event_at
        return {
            "events_ingested": ingested,
            "invalid_lines": invalid_lines,
            "alerts_created": alerts_created,
        }
