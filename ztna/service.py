import ipaddress
import json
import uuid
from pathlib import Path

from .storage import Storage, utc_now


class NotFoundError(Exception):
    pass


def _required_string(payload, key, max_length=200):
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise ValueError(f"{key} must be a non-empty string of at most {max_length} characters")
    return value.strip()


def _boolean(payload, key, default=None):
    value = payload.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be a boolean")
    return value


def _integer(payload, key, minimum=0, maximum=2**63 - 1):
    value = payload.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{key} must be an integer between {minimum} and {maximum}")
    return value


class ZTNAService:
    def __init__(self, db_path, policy_path, egress_alert_bytes=100_000_000):
        if egress_alert_bytes < 1:
            raise ValueError("egress alert threshold must be positive")
        self.storage = Storage(db_path)
        with Path(policy_path).open(encoding="utf-8") as policy_file:
            self.policies = json.load(policy_file)
        ceiling = self.policies.get("max_device_risk_score")
        rules = self.policies.get("rules")
        if (
            isinstance(ceiling, bool) or not isinstance(ceiling, int)
            or not 0 <= ceiling <= 100 or not isinstance(rules, list)
        ):
            raise ValueError("policy file must define max_device_risk_score (0-100) and rules")
        for rule in rules:
            if (
                not isinstance(rule, dict)
                or not isinstance(rule.get("name"), str)
                or not isinstance(rule.get("resource"), str)
                or not isinstance(rule.get("roles"), list)
                or rule.get("effect") not in ("allow", "deny")
                or not all(isinstance(role, str) for role in rule["roles"])
            ):
                raise ValueError("each policy rule must define name, resource, roles, and effect")
        self.egress_alert_bytes = egress_alert_bytes

    def create_identity(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        identity = {
            "id": uuid.uuid4().hex,
            "name": _required_string(payload, "name"),
            "email": _required_string(payload, "email", 254),
            "role": _required_string(payload, "role", 80),
            "active": _boolean(payload, "active", True),
            "created_at": utc_now(),
        }
        self.storage.create_identity(identity)
        self.storage.add_audit("identity.created", {"identity_id": identity["id"]})
        return identity

    def create_device(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        identity_id = _required_string(payload, "identity_id", 64)
        if not self.storage.get_identity(identity_id):
            raise NotFoundError("identity not found")
        device = {
            "id": uuid.uuid4().hex,
            "identity_id": identity_id,
            "compliant": _boolean(payload, "compliant"),
            "encrypted": _boolean(payload, "encrypted"),
            "risk_score": _integer(payload, "risk_score", 0, 100),
            "created_at": utc_now(),
        }
        self.storage.create_device(device)
        self.storage.add_audit(
            "device.registered",
            {"device_id": device["id"], "identity_id": identity_id},
        )
        return device

    def decide_access(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        identity_id = _required_string(payload, "identity_id", 64)
        device_id = _required_string(payload, "device_id", 64)
        resource = _required_string(payload, "resource", 200)
        identity = self.storage.get_identity(identity_id)
        device = self.storage.get_device(device_id)
        allowed, reason, policy_name = False, "identity or device not found", None
        if identity and device:
            if not identity["active"]:
                reason = "identity is inactive"
            elif device["identity_id"] != identity_id:
                reason = "device does not belong to identity"
            elif not device["compliant"]:
                reason = "device is not compliant"
            elif not device["encrypted"]:
                reason = "device storage is not encrypted"
            elif device["risk_score"] > self.policies["max_device_risk_score"]:
                reason = "device risk score exceeds policy ceiling"
            else:
                matching = [
                    rule for rule in self.policies["rules"]
                    if rule["resource"] == resource and identity["role"] in rule["roles"]
                ]
                if matching:
                    selected = next(
                        (rule for rule in matching if rule["effect"] == "deny"),
                        matching[0],
                    )
                    allowed = selected["effect"] == "allow"
                    reason = f"policy {selected['name']} {'allowed' if allowed else 'denied'} access"
                    policy_name = selected["name"]
                else:
                    reason = "no matching allow policy"
        decision = {
            "id": uuid.uuid4().hex,
            "identity_id": identity_id,
            "device_id": device_id,
            "resource": resource,
            "allowed": allowed,
            "reason": reason,
            "policy_name": policy_name,
            "created_at": utc_now(),
        }
        self.storage.create_decision(decision)
        self.storage.add_audit(
            "access.allowed" if allowed else "access.denied",
            {
                "decision_id": decision["id"],
                "identity_id": identity_id,
                "device_id": device_id,
                "resource": resource,
                "reason": reason,
                "policy_name": policy_name,
            },
        )
        return decision

    def ingest_telemetry(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        flow = {
            "id": uuid.uuid4().hex,
            "src_ip": _required_string(payload, "src_ip", 45),
            "dst_ip": _required_string(payload, "dst_ip", 45),
            "protocol": _required_string(payload, "protocol", 10).upper(),
            "bytes_out": _integer(payload, "bytes_out"),
            "bytes_in": _integer(payload, "bytes_in"),
            "allowed": _boolean(payload, "allowed", True),
            "identity_id": payload.get("identity_id"),
            "device_id": payload.get("device_id"),
            "created_at": utc_now(),
        }
        for key in ("src_ip", "dst_ip"):
            try:
                ipaddress.ip_address(flow[key])
            except ValueError as exc:
                raise ValueError(f"{key} must be a valid IP address") from exc
        if flow["protocol"] not in ("TCP", "UDP", "ICMP", "OTHER"):
            raise ValueError("protocol must be TCP, UDP, ICMP, or OTHER")
        for key in ("identity_id", "device_id"):
            if flow[key] is not None and (
                not isinstance(flow[key], str) or not flow[key] or len(flow[key]) > 64
            ):
                raise ValueError(f"{key} must be null or a non-empty string of at most 64 characters")
        self.storage.create_flow(flow)
        self.storage.add_audit(
            "telemetry.ingested",
            {"flow_id": flow["id"], "src_ip": flow["src_ip"], "dst_ip": flow["dst_ip"]},
        )
        alerts = []
        if not flow["allowed"]:
            alerts.append(self._create_alert(
                flow, "blocked-flow", "medium", "Network flow was blocked by policy"
            ))
        if flow["bytes_out"] >= self.egress_alert_bytes:
            alerts.append(self._create_alert(
                flow, "high-egress-volume", "high", "Outbound volume reached the configured threshold"
            ))
        return {"flow": flow, "alerts": alerts}

    def _create_alert(self, flow, rule, severity, description):
        alert = {
            "id": uuid.uuid4().hex,
            "flow_id": flow["id"],
            "rule": rule,
            "severity": severity,
            "description": description,
            "acknowledged": 0,
            "created_at": utc_now(),
        }
        self.storage.create_alert(alert)
        self.storage.add_audit(
            "alert.created", {"alert_id": alert["id"], "flow_id": flow["id"], "rule": rule}
        )
        return alert

    def acknowledge_alert(self, alert_id):
        alert = self.storage.acknowledge_alert(alert_id)
        if alert is None:
            raise NotFoundError("alert not found")
        self.storage.add_audit("alert.acknowledged", {"alert_id": alert_id})
        return alert

    def list_identities(self):
        return self.storage.list_identities()

    def list_devices(self):
        return self.storage.list_devices()

    def list_alerts(self):
        return self.storage.list_alerts()

    def list_audit(self):
        return self.storage.list_audit()

    def summary(self):
        return self.storage.summary()

    def close(self):
        self.storage.close()
