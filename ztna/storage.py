import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Storage:
    def __init__(self, path):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.connection.execute("PRAGMA foreign_keys = ON")
            self.connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS identities (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    role TEXT NOT NULL,
                    active INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    identity_id TEXT NOT NULL REFERENCES identities(id),
                    compliant INTEGER NOT NULL,
                    encrypted INTEGER NOT NULL,
                    risk_score INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS decisions (
                    id TEXT PRIMARY KEY,
                    identity_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    allowed INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    policy_name TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS telemetry (
                    id TEXT PRIMARY KEY,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    bytes_out INTEGER NOT NULL,
                    bytes_in INTEGER NOT NULL,
                    allowed INTEGER NOT NULL,
                    identity_id TEXT,
                    device_id TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    flow_id TEXT NOT NULL REFERENCES telemetry(id),
                    rule TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    acknowledged_at TEXT
                );
                CREATE TABLE IF NOT EXISTS audit (
                    id TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _record(row):
        if row is None:
            return None
        record = dict(row)
        for field in ("active", "compliant", "encrypted", "allowed", "acknowledged"):
            if field in record:
                record[field] = bool(record[field])
        return record

    def create_identity(self, identity):
        with self.lock:
            self.connection.execute(
                "INSERT INTO identities VALUES (?, ?, ?, ?, ?, ?)",
                (
                    identity["id"], identity["name"], identity["email"],
                    identity["role"], int(identity["active"]), identity["created_at"],
                ),
            )
            self.connection.commit()
        return identity

    def get_identity(self, identity_id):
        with self.lock:
            return self._record(
                self.connection.execute(
                    "SELECT * FROM identities WHERE id = ?", (identity_id,)
                ).fetchone()
            )

    def list_identities(self):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM identities ORDER BY created_at DESC"
            ).fetchall()
        return [self._record(row) for row in rows]

    def create_device(self, device):
        with self.lock:
            self.connection.execute(
                "INSERT INTO devices VALUES (?, ?, ?, ?, ?, ?)",
                (
                    device["id"], device["identity_id"], int(device["compliant"]),
                    int(device["encrypted"]), device["risk_score"], device["created_at"],
                ),
            )
            self.connection.commit()
        return device

    def get_device(self, device_id):
        with self.lock:
            return self._record(
                self.connection.execute(
                    "SELECT * FROM devices WHERE id = ?", (device_id,)
                ).fetchone()
            )

    def list_devices(self):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM devices ORDER BY created_at DESC"
            ).fetchall()
        return [self._record(row) for row in rows]

    def create_decision(self, decision):
        with self.lock:
            self.connection.execute(
                "INSERT INTO decisions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    decision["id"], decision["identity_id"], decision["device_id"],
                    decision["resource"], int(decision["allowed"]), decision["reason"],
                    decision["policy_name"], decision["created_at"],
                ),
            )
            self.connection.commit()
        return decision

    def create_flow(self, flow):
        with self.lock:
            self.connection.execute(
                "INSERT INTO telemetry VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    flow["id"], flow["src_ip"], flow["dst_ip"], flow["protocol"],
                    flow["bytes_out"], flow["bytes_in"], int(flow["allowed"]),
                    flow["identity_id"], flow["device_id"], flow["created_at"],
                ),
            )
            self.connection.commit()
        return flow

    def create_alert(self, alert):
        with self.lock:
            self.connection.execute(
                "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, 0, ?, NULL)",
                (
                    alert["id"], alert["flow_id"], alert["rule"], alert["severity"],
                    alert["description"], alert["created_at"],
                ),
            )
            self.connection.commit()
        return alert

    def list_alerts(self):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM alerts ORDER BY created_at DESC"
            ).fetchall()
        return [self._record(row) for row in rows]

    def acknowledge_alert(self, alert_id):
        acknowledged_at = utc_now()
        with self.lock:
            cursor = self.connection.execute(
                "UPDATE alerts SET acknowledged = 1, acknowledged_at = ? WHERE id = ?",
                (acknowledged_at, alert_id),
            )
            if cursor.rowcount == 0:
                return None
            self.connection.commit()
            row = self.connection.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
        return self._record(row)

    def add_audit(self, action, detail):
        event = {
            "id": uuid.uuid4().hex,
            "action": action,
            "detail": json.dumps(detail, sort_keys=True, separators=(",", ":")),
            "created_at": utc_now(),
        }
        with self.lock:
            self.connection.execute(
                "INSERT INTO audit VALUES (?, ?, ?, ?)",
                (event["id"], event["action"], event["detail"], event["created_at"]),
            )
            self.connection.commit()
        return event

    def list_audit(self, limit=100):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM audit ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        events = [self._record(row) for row in rows]
        for event in events:
            event["detail"] = json.loads(event["detail"])
        return events

    def summary(self):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(
            timespec="seconds"
        )
        with self.lock:
            return {
                "identities": self.connection.execute(
                    "SELECT COUNT(*) FROM identities"
                ).fetchone()[0],
                "devices": self.connection.execute(
                    "SELECT COUNT(*) FROM devices"
                ).fetchone()[0],
                "open_alerts": self.connection.execute(
                    "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0"
                ).fetchone()[0],
                "flows_24h": self.connection.execute(
                    "SELECT COUNT(*) FROM telemetry WHERE created_at >= ?",
                    (cutoff,),
                ).fetchone()[0],
            }

    def close(self):
        with self.lock:
            self.connection.close()
