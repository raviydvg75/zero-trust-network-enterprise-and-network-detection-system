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
            self.connection.execute("PRAGMA busy_timeout = 5000")
            self.connection.execute("PRAGMA journal_mode = WAL")
            self.connection.execute("PRAGMA synchronous = NORMAL")
            self.connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS identities (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    role TEXT NOT NULL,
                    department TEXT NOT NULL DEFAULT 'General',
                    active INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    identity_id TEXT NOT NULL REFERENCES identities(id),
                    compliant INTEGER NOT NULL,
                    encrypted INTEGER NOT NULL,
                    risk_score INTEGER NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS security_alerts (
                    id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    rule TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT NOT NULL,
                    details TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    acknowledged_at TEXT
                );
                CREATE TABLE IF NOT EXISTS network_segments (
                    id TEXT PRIMARY KEY,
                    department TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    cidr TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS firewall_rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    source_department TEXT NOT NULL,
                    destination_department TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    destination_port INTEGER,
                    roles TEXT NOT NULL,
                    effect TEXT NOT NULL,
                    priority INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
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
                    dst_port INTEGER,
                    source_segment TEXT,
                    destination_segment TEXT,
                    policy_allowed INTEGER,
                    policy_reason TEXT,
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
                CREATE TABLE IF NOT EXISTS access_policies (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    roles TEXT NOT NULL,
                    effect TEXT NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 100,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS system_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS auth_events (
                    id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    success INTEGER NOT NULL,
                    remote_addr TEXT NOT NULL,
                    occurred_at REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    details TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS network_events (
                    id TEXT PRIMARY KEY,
                    source_id TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL DEFAULT 'suricata_file',
                    event_type TEXT NOT NULL,
                    event_time TEXT,
                    src_ip TEXT,
                    dest_ip TEXT,
                    src_port INTEGER,
                    dest_port INTEGER,
                    protocol TEXT,
                    app_protocol TEXT,
                    signature TEXT,
                    category TEXT,
                    severity INTEGER,
                    bytes_toserver INTEGER,
                    bytes_toclient INTEGER,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS admin_user (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    email TEXT NOT NULL DEFAULT '',
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS siem_outbox (
                    id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    delivered_at TEXT,
                    last_error TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_siem_outbox_pending
                    ON siem_outbox(delivered_at, next_attempt_at, created_at);
                """
            )
            self.connection.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_auth_events_ip_time
                    ON auth_events(remote_addr, occurred_at);
                CREATE INDEX IF NOT EXISTS idx_access_policies_resource_enabled
                    ON access_policies(resource, enabled);
                CREATE INDEX IF NOT EXISTS idx_alerts_created
                    ON alerts(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_security_alerts_created
                    ON security_alerts(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_network_events_created
                    ON network_events(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_network_events_src
                    ON network_events(src_ip, created_at DESC);
                """
            )
            admin_columns = {
                row["name"] for row in self.connection.execute(
                    "PRAGMA table_info(admin_user)"
                ).fetchall()
            }
            if "email" not in admin_columns:
                self.connection.execute(
                    "ALTER TABLE admin_user ADD COLUMN email TEXT NOT NULL DEFAULT ''"
                )
                self.connection.commit()
            identity_columns = {
                row["name"] for row in self.connection.execute(
                    "PRAGMA table_info(identities)"
                ).fetchall()
            }
            if "department" not in identity_columns:
                self.connection.execute(
                    "ALTER TABLE identities ADD COLUMN department TEXT NOT NULL DEFAULT 'General'"
                )
            device_columns = {
                row["name"] for row in self.connection.execute(
                    "PRAGMA table_info(devices)"
                ).fetchall()
            }
            if "active" not in device_columns:
                self.connection.execute(
                    "ALTER TABLE devices ADD COLUMN active INTEGER NOT NULL DEFAULT 1"
                )
            telemetry_columns = {
                row["name"] for row in self.connection.execute(
                    "PRAGMA table_info(telemetry)"
                ).fetchall()
            }
            telemetry_migrations = {
                "dst_port": "INTEGER",
                "source_segment": "TEXT",
                "destination_segment": "TEXT",
                "policy_allowed": "INTEGER",
                "policy_reason": "TEXT",
            }
            for name, column_type in telemetry_migrations.items():
                if name not in telemetry_columns:
                    self.connection.execute(
                        f"ALTER TABLE telemetry ADD COLUMN {name} {column_type}"
                    )
            network_event_columns = {
                row["name"] for row in self.connection.execute(
                    "PRAGMA table_info(network_events)"
                ).fetchall()
            }
            if "source" not in network_event_columns:
                self.connection.execute(
                    "ALTER TABLE network_events ADD COLUMN source TEXT NOT NULL DEFAULT 'suricata_file'"
                )
            self.connection.commit()

    def admin_exists(self):
        with self.lock:
            return self.connection.execute(
                "SELECT 1 FROM admin_user WHERE id = 1"
            ).fetchone() is not None

    def create_admin(self, username, email, salt, password_hash, created_at):
        with self.lock:
            if self.connection.execute(
                "SELECT 1 FROM admin_user WHERE id = 1"
            ).fetchone():
                return False
            self.connection.execute(
                "INSERT INTO admin_user "
                "(id, username, email, password_salt, password_hash, created_at) "
                "VALUES (1, ?, ?, ?, ?, ?)",
                (username, email, salt, password_hash, created_at),
            )
            self.connection.commit()
        return True

    def get_admin(self):
        with self.lock:
            row = self.connection.execute(
                "SELECT username, email, password_salt, password_hash FROM admin_user WHERE id = 1"
            ).fetchone()
        return self._record(row)

    def set_admin_email(self, email):
        with self.lock:
            cursor = self.connection.execute(
                "UPDATE admin_user SET email = ? WHERE id = 1",
                (email,),
            )
            self.connection.commit()
        return cursor.rowcount > 0

    def reset_admin_password(self, salt, password_hash):
        with self.lock:
            cursor = self.connection.execute(
                "UPDATE admin_user SET password_salt = ?, password_hash = ? WHERE id = 1",
                (salt, password_hash),
            )
            self.connection.commit()
        return cursor.rowcount > 0

    @staticmethod
    def _record(row):
        if row is None:
            return None
        record = dict(row)
        for field in (
            "active", "compliant", "encrypted", "allowed", "acknowledged",
            "policy_allowed", "enabled",
        ):
            if field in record and record[field] is not None:
                record[field] = bool(record[field])
        return record

    def create_identity(self, identity):
        with self.lock:
            self.connection.execute(
                "INSERT INTO identities "
                "(id, name, email, role, department, active, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    identity["id"], identity["name"], identity["email"],
                    identity["role"], identity["department"], int(identity["active"]),
                    identity["created_at"],
                ),
            )
            self.connection.commit()
        return identity

    def update_identity_access(self, identity_id, role, department):
        with self.lock:
            cursor = self.connection.execute(
                "UPDATE identities SET role = ?, department = ? WHERE id = ?",
                (role, department, identity_id),
            )
            if not cursor.rowcount:
                return None
            self.connection.commit()
            row = self.connection.execute(
                "SELECT * FROM identities WHERE id = ?", (identity_id,)
            ).fetchone()
        return self._record(row)

    def update_identity(self, identity):
        with self.lock:
            cursor = self.connection.execute(
                """
                UPDATE identities
                SET name = ?, email = ?, role = ?, department = ?, active = ?
                WHERE id = ?
                """,
                (
                    identity["name"], identity["email"], identity["role"],
                    identity["department"], int(identity["active"]), identity["id"],
                ),
            )
            if not cursor.rowcount:
                return None
            self.connection.commit()
            row = self.connection.execute(
                "SELECT * FROM identities WHERE id = ?", (identity["id"],)
            ).fetchone()
        return self._record(row)

    def list_network_segments(self):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM network_segments ORDER BY department COLLATE NOCASE"
            ).fetchall()
        return [self._record(row) for row in rows]

    def create_network_segment(self, segment):
        with self.lock:
            self.connection.execute(
                "INSERT INTO network_segments VALUES (?, ?, ?, ?)",
                (segment["id"], segment["department"], segment["cidr"], segment["created_at"]),
            )
            self.connection.commit()
        return segment

    def list_firewall_rules(self):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM firewall_rules ORDER BY priority, created_at"
            ).fetchall()
        rules = [self._record(row) for row in rows]
        for rule in rules:
            rule["roles"] = json.loads(rule["roles"])
        return rules

    def create_firewall_rule(self, rule):
        with self.lock:
            self.connection.execute(
                """
                INSERT INTO firewall_rules (
                    id, name, source_department, destination_department, protocol,
                    destination_port, roles, effect, priority, enabled, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule["id"], rule["name"], rule["source_department"],
                    rule["destination_department"], rule["protocol"],
                    rule["destination_port"],
                    json.dumps(rule["roles"], separators=(",", ":")),
                    rule["effect"], rule["priority"], int(rule["enabled"]),
                    rule["created_at"],
                ),
            )
            self.connection.commit()
        return rule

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
                """
                INSERT INTO devices (
                    id, identity_id, compliant, encrypted, risk_score, active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device["id"], device["identity_id"], int(device["compliant"]),
                    int(device["encrypted"]), device["risk_score"],
                    int(device.get("active", True)), device["created_at"],
                ),
            )
            self.connection.commit()
        return device

    def update_device(self, device):
        with self.lock:
            cursor = self.connection.execute(
                """
                UPDATE devices
                SET identity_id = ?, compliant = ?, encrypted = ?, risk_score = ?, active = ?
                WHERE id = ?
                """,
                (
                    device["identity_id"], int(device["compliant"]),
                    int(device["encrypted"]), device["risk_score"],
                    int(device["active"]), device["id"],
                ),
            )
            if not cursor.rowcount:
                return None
            self.connection.commit()
            row = self.connection.execute(
                "SELECT * FROM devices WHERE id = ?", (device["id"],)
            ).fetchone()
        return self._record(row)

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

    def seed_access_policies(self, rules, created_at):
        with self.lock:
            seeded = self.connection.execute(
                "SELECT value FROM system_config WHERE key = 'access_policies_seeded'"
            ).fetchone()
            if seeded:
                return False
            for rule in rules:
                self.connection.execute(
                    """
                    INSERT INTO access_policies (
                        id, name, resource, roles, effect, priority, enabled,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (
                        uuid.uuid4().hex,
                        rule["name"],
                        rule["resource"],
                        json.dumps(rule["roles"], separators=(",", ":")),
                        rule["effect"],
                        rule.get("priority", 100),
                        created_at,
                        created_at,
                    ),
                )
            self.connection.execute(
                "INSERT INTO system_config (key, value, updated_at) VALUES (?, ?, ?)",
                ("access_policies_seeded", "1", created_at),
            )
            self.connection.commit()
        return True

    def get_system_config(self, key):
        with self.lock:
            row = self.connection.execute(
                "SELECT value FROM system_config WHERE key = ?", (key,)
            ).fetchone()
        return row["value"] if row else None

    def set_system_config(self, key, value, updated_at):
        with self.lock:
            self.connection.execute(
                """
                INSERT INTO system_config (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, updated_at),
            )
            self.connection.commit()

    def list_access_policies(self):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM access_policies ORDER BY priority, created_at, id"
            ).fetchall()
        policies = [self._record(row) for row in rows]
        for policy in policies:
            policy["roles"] = json.loads(policy["roles"])
        return policies

    def create_access_policy(self, policy):
        with self.lock:
            self.connection.execute(
                """
                INSERT INTO access_policies (
                    id, name, resource, roles, effect, priority, enabled,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    policy["id"], policy["name"], policy["resource"],
                    json.dumps(policy["roles"], separators=(",", ":")),
                    policy["effect"], policy["priority"], int(policy["enabled"]),
                    policy["created_at"], policy["updated_at"],
                ),
            )
            self.connection.commit()
        return policy

    def get_access_policy(self, policy_id):
        with self.lock:
            row = self.connection.execute(
                "SELECT * FROM access_policies WHERE id = ?", (policy_id,)
            ).fetchone()
        policy = self._record(row)
        if policy:
            policy["roles"] = json.loads(policy["roles"])
        return policy

    def update_access_policy(self, policy):
        with self.lock:
            cursor = self.connection.execute(
                """
                UPDATE access_policies
                SET name = ?, resource = ?, roles = ?, effect = ?, priority = ?,
                    enabled = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    policy["name"], policy["resource"],
                    json.dumps(policy["roles"], separators=(",", ":")),
                    policy["effect"], policy["priority"], int(policy["enabled"]),
                    policy["updated_at"], policy["id"],
                ),
            )
            if not cursor.rowcount:
                return None
            self.connection.commit()
        return policy

    def delete_access_policy(self, policy_id):
        with self.lock:
            cursor = self.connection.execute(
                "DELETE FROM access_policies WHERE id = ?", (policy_id,)
            )
            self.connection.commit()
        return cursor.rowcount > 0

    def record_auth_event(self, event_type, success, remote_addr, occurred_at, created_at, details=None):
        with self.lock:
            self.connection.execute(
                """
                INSERT INTO auth_events (
                    id, event_type, success, remote_addr, occurred_at, created_at, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    uuid.uuid4().hex, event_type, int(success), remote_addr,
                    occurred_at, created_at,
                    json.dumps(details or {}, sort_keys=True, separators=(",", ":")),
                ),
            )
            self.connection.commit()
        return {
            "event_type": event_type,
            "success": bool(success),
            "remote_addr": remote_addr,
            "occurred_at": occurred_at,
            "created_at": created_at,
        }

    def count_recent_login_failures(self, remote_addr, cutoff):
        with self.lock:
            row = self.connection.execute(
                """
                SELECT COUNT(*)
                FROM auth_events
                WHERE remote_addr = ?
                  AND event_type = 'login_failed'
                  AND success = 0
                  AND occurred_at >= ?
                  AND occurred_at > COALESCE((
                      SELECT MAX(occurred_at)
                      FROM auth_events
                      WHERE remote_addr = ? AND event_type = 'login_success'
                  ), 0)
                """,
                (remote_addr, cutoff, remote_addr),
            ).fetchone()
        return row[0]

    def list_auth_events(self, limit=100):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM auth_events ORDER BY occurred_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        events = [self._record(row) for row in rows]
        for event in events:
            event["success"] = bool(event["success"])
            event["details"] = json.loads(event["details"])
        return events

    def list_decisions(self, limit=100):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM decisions ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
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
                """
                INSERT INTO telemetry (
                    id, src_ip, dst_ip, protocol, bytes_out, bytes_in, allowed,
                    identity_id, device_id, dst_port, source_segment,
                    destination_segment, policy_allowed, policy_reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    flow["id"], flow["src_ip"], flow["dst_ip"], flow["protocol"],
                    flow["bytes_out"], flow["bytes_in"], int(flow["allowed"]),
                    flow["identity_id"], flow["device_id"], flow["dst_port"],
                    flow["source_segment"], flow["destination_segment"],
                    None if flow["policy_allowed"] is None else int(flow["policy_allowed"]),
                    flow["policy_reason"], flow["created_at"],
                ),
            )
            self.connection.commit()
        return flow

    def create_network_event(self, event):
        with self.lock:
            cursor = self.connection.execute(
                """
                INSERT OR IGNORE INTO network_events (
                    id, source_id, source, event_type, event_time, src_ip, dest_ip,
                    src_port, dest_port, protocol, app_protocol, signature,
                    category, severity, bytes_toserver, bytes_toclient, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["id"], event["source_id"], event["source"], event["event_type"],
                    event["event_time"], event["src_ip"], event["dest_ip"],
                    event["src_port"], event["dest_port"], event["protocol"],
                    event["app_protocol"], event["signature"], event["category"],
                    event["severity"], event["bytes_toserver"],
                    event["bytes_toclient"], event["created_at"],
                ),
            )
            if cursor.rowcount:
                self.connection.commit()
        return cursor.rowcount > 0

    def list_network_events(self, limit=100):
        limit = max(1, min(int(limit), 500))
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM network_events ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._record(row) for row in rows]

    def network_ingestion_summary(self, source):
        with self.lock:
            row = self.connection.execute(
                """
                SELECT COUNT(*) AS events, MAX(created_at) AS last_event_at
                FROM network_events WHERE source = ?
                """,
                (source,),
            ).fetchone()
        return dict(row)

    def enqueue_siem_event(self, event_id, payload):
        created_at = utc_now()
        with self.lock:
            cursor = self.connection.execute(
                """
                INSERT OR IGNORE INTO siem_outbox
                    (id, payload, attempts, next_attempt_at, created_at)
                VALUES (?, ?, 0, ?, ?)
                """,
                (
                    event_id,
                    json.dumps(payload, sort_keys=True, separators=(",", ":")),
                    created_at,
                    created_at,
                ),
            )
            if cursor.rowcount:
                self.connection.commit()
        return cursor.rowcount > 0

    def pending_siem_events(self, limit=25):
        now = utc_now()
        with self.lock:
            rows = self.connection.execute(
                """
                SELECT id, payload, attempts, created_at
                FROM siem_outbox
                WHERE delivered_at IS NULL AND next_attempt_at <= ?
                ORDER BY created_at, rowid
                LIMIT ?
                """,
                (now, max(1, min(int(limit), 100))),
            ).fetchall()
        events = []
        for row in rows:
            event = dict(row)
            event["payload"] = json.loads(event["payload"])
            events.append(event)
        return events

    def mark_siem_event_delivered(self, event_id, delivered_at):
        with self.lock:
            self.connection.execute(
                """
                UPDATE siem_outbox
                SET delivered_at = ?, last_error = NULL
                WHERE id = ? AND delivered_at IS NULL
                """,
                (delivered_at, event_id),
            )
            self.connection.execute(
                """
                DELETE FROM siem_outbox
                WHERE delivered_at IS NOT NULL
                  AND id IN (
                    SELECT id FROM siem_outbox
                    WHERE delivered_at IS NOT NULL
                    ORDER BY delivered_at DESC
                    LIMIT -1 OFFSET 10000
                  )
                """
            )
            self.connection.commit()

    def mark_siem_event_failed(self, event_id, error, next_attempt_at):
        with self.lock:
            self.connection.execute(
                """
                UPDATE siem_outbox
                SET attempts = attempts + 1, next_attempt_at = ?, last_error = ?
                WHERE id = ? AND delivered_at IS NULL
                """,
                (next_attempt_at, error[:240], event_id),
            )
            self.connection.commit()
            row = self.connection.execute(
                "SELECT attempts FROM siem_outbox WHERE id = ?", (event_id,)
            ).fetchone()
        return int(row["attempts"]) if row else 0

    def siem_outbox_summary(self):
        with self.lock:
            pending = self.connection.execute(
                "SELECT COUNT(*) FROM siem_outbox WHERE delivered_at IS NULL"
            ).fetchone()[0]
            latest = self.connection.execute(
                "SELECT MAX(delivered_at) FROM siem_outbox"
            ).fetchone()[0]
        return {"pending": int(pending), "last_delivered_at": latest}

    def list_flows(self, limit=100):
        with self.lock:
            rows = self.connection.execute(
                "SELECT * FROM telemetry ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._record(row) for row in rows]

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

    def create_security_alert(self, alert):
        with self.lock:
            self.connection.execute(
                """
                INSERT INTO security_alerts (
                    id, source, rule, severity, description, details,
                    acknowledged, created_at, acknowledged_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, NULL)
                """,
                (
                    alert["id"], alert["source"], alert["rule"], alert["severity"],
                    alert["description"],
                    json.dumps(alert["details"], sort_keys=True, separators=(",", ":")),
                    alert["created_at"],
                ),
            )
            self.connection.commit()
        return alert

    def list_alerts(self):
        with self.lock:
            flow_rows = self.connection.execute(
                "SELECT * FROM alerts ORDER BY created_at DESC"
            ).fetchall()
            security_rows = self.connection.execute(
                "SELECT * FROM security_alerts ORDER BY created_at DESC"
            ).fetchall()
        alerts = [self._record(row) for row in flow_rows]
        for row in security_rows:
            alert = self._record(row)
            alert["details"] = json.loads(alert.pop("details"))
            alert["flow_id"] = None
            alerts.append(alert)
        return sorted(alerts, key=lambda alert: alert["created_at"], reverse=True)

    def acknowledge_alert(self, alert_id):
        acknowledged_at = utc_now()
        with self.lock:
            cursor = self.connection.execute(
                "UPDATE alerts SET acknowledged = 1, acknowledged_at = ? WHERE id = ?",
                (acknowledged_at, alert_id),
            )
            if cursor.rowcount:
                self.connection.commit()
                row = self.connection.execute(
                    "SELECT * FROM alerts WHERE id = ?", (alert_id,)
                ).fetchone()
                return self._record(row)
            cursor = self.connection.execute(
                "UPDATE security_alerts SET acknowledged = 1, acknowledged_at = ? WHERE id = ?",
                (acknowledged_at, alert_id),
            )
            if not cursor.rowcount:
                return None
            self.connection.commit()
            row = self.connection.execute(
                "SELECT * FROM security_alerts WHERE id = ?", (alert_id,)
            ).fetchone()
        alert = self._record(row)
        alert["details"] = json.loads(alert["details"])
        alert["flow_id"] = None
        return alert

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
            telemetry_count = self.connection.execute(
                "SELECT COUNT(*) FROM telemetry WHERE created_at >= ?",
                (cutoff,),
            ).fetchone()[0]
            network_event_count = self.connection.execute(
                "SELECT COUNT(*) FROM network_events WHERE created_at >= ?",
                (cutoff,),
            ).fetchone()[0]
            return {
                "identities": self.connection.execute(
                    "SELECT COUNT(*) FROM identities"
                ).fetchone()[0],
                "devices": self.connection.execute(
                    "SELECT COUNT(*) FROM devices"
                ).fetchone()[0],
                "open_alerts": self.connection.execute(
                    "SELECT (SELECT COUNT(*) FROM alerts WHERE acknowledged = 0) + "
                    "(SELECT COUNT(*) FROM security_alerts WHERE acknowledged = 0)"
                ).fetchone()[0],
                "flows_24h": telemetry_count,
                "network_events_24h": network_event_count,
                "network_records_24h": telemetry_count + network_event_count,
            }

    def close(self):
        with self.lock:
            self.connection.close()
