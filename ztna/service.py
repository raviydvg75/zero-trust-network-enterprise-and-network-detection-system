import ipaddress
import json
import sqlite3
import time
import uuid
from pathlib import Path

from .auth import hash_password, verify_password
from .integrations import integration_status
from .storage import Storage, utc_now


class NotFoundError(Exception):
    pass


ROLE_DEFINITIONS = [
    {"name": "employee", "description": "Standard access within an assigned department."},
    {"name": "analyst", "description": "Read operational dashboards and detections."},
    {"name": "department_admin", "description": "Manage access within an assigned department."},
    {"name": "directory_admin", "description": "Access Active Directory resources."},
    {"name": "network_admin", "description": "Access network configuration resources."},
    {"name": "security_admin", "description": "Manage security and role policies."},
    {"name": "admin", "description": "Legacy operator role; protected resources still require scoped roles."},
]
SENSITIVE_RESOURCES = {
    "active_directory",
    "network_configuration",
    "role_management",
}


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
        self.storage.seed_access_policies(rules, utc_now())
        self.egress_alert_bytes = egress_alert_bytes
        self.siem_exporter = None
        self.policies = {
            "max_device_risk_score": ceiling,
            "rules": self.storage.list_access_policies(),
        }

    def _refresh_policy_cache(self):
        self.policies["rules"] = self.storage.list_access_policies()

    def get_policies(self):
        return {
            "max_device_risk_score": self.policies["max_device_risk_score"],
            "rules": self.storage.list_access_policies(),
        }

    def admin_exists(self):
        return self.storage.admin_exists()

    def set_siem_exporter(self, exporter):
        self.siem_exporter = exporter

    def _publish_siem_event(self, event_type, event_id, payload):
        if self.siem_exporter is not None:
            self.siem_exporter.enqueue(event_type, event_id, payload)

    def initialize_admin(self, username, password, email=None):
        if not isinstance(username, str) or not 3 <= len(username.strip()) <= 64:
            raise ValueError("username must be between 3 and 64 characters")
        if (
            not isinstance(password, str)
            or len(password) < 12
            or len(password) > 256
            or not password.strip()
        ):
            raise ValueError("password must be between 12 and 256 characters")
        if email is not None and (
            not isinstance(email, str) or not email.strip() or len(email.strip()) > 254
        ):
            raise ValueError("administrator email must be a non-empty string of at most 254 characters")
        email_value = email.strip() if email is not None else ""
        if self.storage.admin_exists():
            admin = self.storage.get_admin()
            if not admin["email"] and email_value:
                self.storage.set_admin_email(email_value)
            return True
        salt, password_hash = hash_password(password)
        return self.storage.create_admin(
            username.strip(), email_value, salt, password_hash, utc_now()
        )

    def authenticate_admin(self, username, password):
        admin = self.storage.get_admin()
        if (
            not admin
            or not isinstance(username, str)
            or not 3 <= len(username) <= 64
            or not isinstance(password, str)
            or not 12 <= len(password) <= 256
        ):
            return False
        if username.casefold() != admin["username"].casefold():
            return False
        return verify_password(password, admin["password_salt"], admin["password_hash"])

    def record_admin_auth_event(self, event_type, success, remote_addr):
        if event_type not in ("login_success", "login_failed", "login_rate_limited", "logout"):
            raise ValueError("unsupported authentication event")
        if not isinstance(remote_addr, str) or not remote_addr or len(remote_addr) > 64:
            raise ValueError("remote address is invalid")
        occurred_at = time.time()
        self.storage.record_auth_event(
            event_type,
            success,
            remote_addr,
            occurred_at,
            utc_now(),
        )
        self.storage.add_audit(
            f"admin.auth_{event_type}",
            {"remote_addr": remote_addr, "success": bool(success)},
        )
        failures = self.storage.count_recent_login_failures(
            remote_addr, occurred_at - 300
        )
        if event_type == "login_failed" and failures == 5:
            self._create_security_alert(
                source="authentication",
                rule="repeated-admin-login-failures",
                severity="high",
                description="Repeated administrator sign-in failures from one network address",
                details={"remote_addr": remote_addr, "failures": failures, "window_seconds": 300},
            )
        return failures

    def reset_admin_password(self, password):
        if (
            not isinstance(password, str)
            or not 12 <= len(password) <= 256
            or not password.strip()
        ):
            raise ValueError("password must be between 12 and 256 characters")
        salt, password_hash = hash_password(password)
        if not self.storage.reset_admin_password(salt, password_hash):
            raise ValueError("administrator is not configured")
        self.storage.add_audit("admin.password_reset", {})
        return True

    def update_admin_email(self, email):
        if (
            not isinstance(email, str)
            or not email.strip()
            or len(email.strip()) > 254
            or "@" not in email.strip()
            or any(char.isspace() for char in email.strip())
        ):
            raise ValueError("administrator email must be a valid address of at most 254 characters")
        normalized_email = email.strip()
        if not self.storage.set_admin_email(normalized_email):
            raise ValueError("administrator is not configured")
        self.storage.add_audit("admin.recovery_email_updated", {})
        return normalized_email

    def create_identity(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        department = payload.get("department", "General")
        if not isinstance(department, str) or not department.strip() or len(department.strip()) > 80:
            raise ValueError("department must be a non-empty string of at most 80 characters")
        department = department.strip()
        email = _required_string(payload, "email", 254)
        if "@" not in email or any(char.isspace() for char in email):
            raise ValueError("email must be a valid address")
        segments = self.storage.list_network_segments()
        if segments and not any(
            segment["department"].casefold() == department.casefold()
            for segment in segments
        ):
            raise ValueError("department must have a configured network segment")
        identity = {
            "id": uuid.uuid4().hex,
            "name": _required_string(payload, "name"),
            "email": email,
            "role": _required_string(payload, "role", 80),
            "department": department,
            "active": _boolean(payload, "active", True),
            "created_at": utc_now(),
        }
        self.storage.create_identity(identity)
        self.storage.add_audit("identity.created", {"identity_id": identity["id"]})
        return identity

    def update_identity(self, identity_id, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        identity = self.storage.get_identity(identity_id)
        if identity is None:
            raise NotFoundError("identity not found")
        name = _required_string(payload, "name", 200) if "name" in payload else identity["name"]
        email = _required_string(payload, "email", 254) if "email" in payload else identity["email"]
        if "@" not in email or any(char.isspace() for char in email):
            raise ValueError("email must be a valid address")
        role = _required_string(payload, "role", 80) if "role" in payload else identity["role"]
        department = (
            _required_string(payload, "department", 80)
            if "department" in payload else identity["department"]
        )
        active = _boolean(payload, "active") if "active" in payload else identity["active"]
        segments = self.storage.list_network_segments()
        if segments and not any(
            segment["department"].casefold() == department.casefold()
            for segment in segments
        ):
            raise ValueError("department must have a configured network segment")
        identity.update({
            "name": name,
            "email": email,
            "role": role,
            "department": department,
            "active": active,
        })
        updated = self.storage.update_identity(identity)
        self.storage.add_audit(
            "identity.updated",
            {"identity_id": identity_id, "active": active, "role": role, "department": department},
        )
        return updated

    def update_identity_access(self, identity_id, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        updated = self.update_identity(identity_id, payload)
        self.storage.add_audit(
            "identity.access_updated",
            {
                "identity_id": identity_id,
                "role": updated["role"],
                "department": updated["department"],
            },
        )
        return updated

    def list_roles(self):
        return ROLE_DEFINITIONS

    def create_network_segment(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        department = _required_string(payload, "department", 80)
        cidr = _required_string(payload, "cidr", 64)
        try:
            network = ipaddress.ip_network(cidr, strict=True)
        except ValueError as exc:
            raise ValueError("cidr must be a valid canonical network range") from exc
        if network.prefixlen == 0:
            raise ValueError("network segments cannot use a catch-all CIDR")
        for existing in self.storage.list_network_segments():
            existing_network = ipaddress.ip_network(existing["cidr"])
            if network.version == existing_network.version and network.overlaps(existing_network):
                raise ValueError("network segments must not overlap")
            if department.casefold() == existing["department"].casefold():
                raise ValueError("each department can have only one network segment")
        segment = {
            "id": uuid.uuid4().hex,
            "department": department,
            "cidr": str(network),
            "created_at": utc_now(),
        }
        try:
            self.storage.create_network_segment(segment)
        except sqlite3.IntegrityError as exc:
            raise ValueError("department or CIDR is already configured") from exc
        self.storage.add_audit(
            "network.segment_created",
            {"department": department, "cidr": str(network)},
        )
        return segment

    def list_network_segments(self):
        return self.storage.list_network_segments()

    def create_firewall_rule(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        segments = self.storage.list_network_segments()
        departments = {segment["department"].casefold(): segment["department"] for segment in segments}
        source = _required_string(payload, "source_department", 80)
        destination = _required_string(payload, "destination_department", 80)
        selectable = {"*", "external", "unassigned"}
        for name, value in (("source_department", source), ("destination_department", destination)):
            normalized = value.casefold()
            if normalized in selectable:
                if normalized == "external" and name == "source_department":
                    raise ValueError("External is a destination-only segment")
                if normalized == "unassigned" and name == "destination_department":
                    raise ValueError("Unassigned is a source-only segment")
                if normalized != "*":
                    if name == "source_department":
                        source = normalized.title()
                    else:
                        destination = normalized.title()
            elif normalized not in departments:
                raise ValueError(f"{name} must match a configured department or wildcard")
            elif name == "source_department":
                source = departments[normalized]
            else:
                destination = departments[normalized]
        protocol = _required_string(payload, "protocol", 10).upper()
        if protocol not in ("ANY", "TCP", "UDP", "ICMP", "OTHER"):
            raise ValueError("protocol must be ANY, TCP, UDP, ICMP, or OTHER")
        port_value = payload.get("destination_port")
        destination_port = None
        if port_value not in (None, ""):
            if isinstance(port_value, bool) or not isinstance(port_value, int) or not 1 <= port_value <= 65535:
                raise ValueError("destination_port must be between 1 and 65535")
            if protocol not in ("TCP", "UDP"):
                raise ValueError("destination_port requires TCP or UDP")
            destination_port = port_value
        roles = payload.get("roles", ["*"])
        if (
            not isinstance(roles, list)
            or not roles
            or not all(isinstance(role, str) and role.strip() for role in roles)
        ):
            raise ValueError("roles must be a non-empty list of role names")
        roles = list(dict.fromkeys(role.strip() for role in roles))
        effect = _required_string(payload, "effect", 10).lower()
        if effect not in ("allow", "deny"):
            raise ValueError("effect must be allow or deny")
        priority = payload.get("priority", 100)
        if isinstance(priority, bool) or not isinstance(priority, int) or not 1 <= priority <= 1000:
            raise ValueError("priority must be an integer between 1 and 1000")
        rule = {
            "id": uuid.uuid4().hex,
            "name": _required_string(payload, "name", 120),
            "source_department": source,
            "destination_department": destination,
            "protocol": protocol,
            "destination_port": destination_port,
            "roles": roles,
            "effect": effect,
            "priority": priority,
            "enabled": _boolean(payload, "enabled", True),
            "created_at": utc_now(),
        }
        self.storage.create_firewall_rule(rule)
        self.storage.add_audit(
            "network.firewall_rule_created",
            {
                "rule_id": rule["id"],
                "source_department": source,
                "destination_department": destination,
                "effect": effect,
                "roles": roles,
            },
        )
        return rule

    def list_firewall_rules(self):
        return self.storage.list_firewall_rules()

    def create_access_policy(self, payload):
        policy = self._validated_access_policy(payload)
        now = utc_now()
        policy.update({
            "id": uuid.uuid4().hex,
            "created_at": now,
            "updated_at": now,
        })
        self.storage.create_access_policy(policy)
        self._refresh_policy_cache()
        self.storage.add_audit(
            "policy.created",
            {"policy_id": policy["id"], "name": policy["name"], "effect": policy["effect"]},
        )
        return policy

    def update_access_policy(self, policy_id, payload):
        existing = self.storage.get_access_policy(policy_id)
        if existing is None:
            raise NotFoundError("policy not found")
        policy = self._validated_access_policy(payload, existing)
        policy.update({
            "id": policy_id,
            "created_at": existing["created_at"],
            "updated_at": utc_now(),
        })
        updated = self.storage.update_access_policy(policy)
        self._refresh_policy_cache()
        self.storage.add_audit(
            "policy.updated",
            {"policy_id": policy_id, "enabled": policy["enabled"], "effect": policy["effect"]},
        )
        return updated

    def _validated_access_policy(self, payload, existing=None):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        allowed_fields = {"name", "resource", "roles", "effect", "priority", "enabled"}
        unknown = set(payload) - allowed_fields
        if unknown:
            raise ValueError(f"unsupported policy fields: {', '.join(sorted(unknown))}")
        values = {
            key: existing[key] if existing else None
            for key in allowed_fields
        }
        if existing is None:
            values.update({"priority": 100, "enabled": True})
        values.update(payload)
        for key in ("name", "resource"):
            if values[key] is None:
                raise ValueError(f"{key} is required")
            values[key] = _required_string(values, key, 120 if key == "name" else 200)
        roles = values["roles"]
        if (
            not isinstance(roles, list)
            or not roles
            or len(roles) > 100
            or not all(isinstance(role, str) and role.strip() and len(role) <= 80 for role in roles)
        ):
            raise ValueError("roles must contain between 1 and 100 non-empty role names")
        values["roles"] = list(dict.fromkeys(role.strip() for role in roles))
        effect = values["effect"]
        if not isinstance(effect, str) or effect.lower() not in ("allow", "deny"):
            raise ValueError("effect must be allow or deny")
        values["effect"] = effect.lower()
        priority = values["priority"]
        if isinstance(priority, bool) or not isinstance(priority, int) or not 1 <= priority <= 1000:
            raise ValueError("priority must be an integer between 1 and 1000")
        values["enabled"] = _boolean(values, "enabled")
        return values

    def delete_access_policy(self, policy_id):
        if not self.storage.delete_access_policy(policy_id):
            raise NotFoundError("policy not found")
        self._refresh_policy_cache()
        self.storage.add_audit("policy.deleted", {"policy_id": policy_id})
        return {"deleted": True, "id": policy_id}

    def create_device(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        identity_id = _required_string(payload, "identity_id", 64)
        identity = self.storage.get_identity(identity_id)
        if not identity:
            raise NotFoundError("identity not found")
        if not identity["active"]:
            raise ValueError("device owner identity is inactive")
        device = {
            "id": uuid.uuid4().hex,
            "identity_id": identity_id,
            "compliant": _boolean(payload, "compliant"),
            "encrypted": _boolean(payload, "encrypted"),
            "risk_score": _integer(payload, "risk_score", 0, 100),
            "active": True,
            "created_at": utc_now(),
        }
        self.storage.create_device(device)
        self.storage.add_audit(
            "device.registered",
            {"device_id": device["id"], "identity_id": identity_id},
        )
        return self._add_device_trust_state(device)

    def update_device(self, device_id, payload):
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        device = self.storage.get_device(device_id)
        if device is None:
            raise NotFoundError("device not found")
        identity_id = (
            _required_string(payload, "identity_id", 64)
            if "identity_id" in payload else device["identity_id"]
        )
        identity = self.storage.get_identity(identity_id)
        if identity is None:
            raise NotFoundError("identity not found")
        if not identity["active"] and (
            identity_id != device["identity_id"]
            or payload.get("active") is not False
        ):
            raise ValueError("device owner identity is inactive")
        updated = {
            **device,
            "identity_id": identity_id,
            "compliant": _boolean(payload, "compliant") if "compliant" in payload else device["compliant"],
            "encrypted": _boolean(payload, "encrypted") if "encrypted" in payload else device["encrypted"],
            "risk_score": _integer(payload, "risk_score", 0, 100) if "risk_score" in payload else device["risk_score"],
            "active": _boolean(payload, "active") if "active" in payload else device["active"],
        }
        updated = self.storage.update_device(updated)
        self.storage.add_audit(
            "device.updated",
            {
                "device_id": device_id,
                "identity_id": identity_id,
                "active": updated["active"],
            },
        )
        return self._add_device_trust_state(updated)

    def _add_device_trust_state(self, device):
        device = dict(device)
        device["trust_state"] = (
            "revoked" if not device["active"]
            else "trusted"
            if (
                device["compliant"]
                and device["encrypted"]
                and device["risk_score"] <= self.policies["max_device_risk_score"]
            )
            else "untrusted"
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
            elif not device["active"]:
                reason = "device is inactive"
            elif not device["encrypted"]:
                reason = "device storage is not encrypted"
            elif device["risk_score"] > self.policies["max_device_risk_score"]:
                reason = "device risk score exceeds policy ceiling"
            else:
                matching = [
                    rule for rule in self.storage.list_access_policies()
                    if (
                        rule["enabled"]
                        and rule["resource"] == resource
                        and identity["role"] in rule["roles"]
                    )
                ]
                matching.sort(key=lambda rule: (rule["priority"], rule["created_at"]))
                if matching:
                    selected = next(
                        (rule for rule in matching if rule["effect"] == "deny"),
                        next((rule for rule in matching if rule["effect"] == "allow"), None),
                    )
                    if selected:
                        allowed = selected["effect"] == "allow"
                        reason = f"policy {selected['name']} {'allowed' if allowed else 'denied'} access"
                        policy_name = selected["name"]
                    else:
                        reason = "no matching allow policy"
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
        resource_key = resource.casefold().replace("-", "_").replace(" ", "_")
        if not allowed and resource_key in SENSITIVE_RESOURCES:
            self._create_security_alert(
                source="access_decision",
                rule="privileged-resource-denied",
                severity="high",
                description=f"Denied access to protected resource: {resource}",
                details={
                    "decision_id": decision["id"],
                    "identity_id": identity_id,
                    "role": identity["role"] if identity else None,
                    "resource": resource,
                    "reason": reason,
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
            "dst_port": None,
            "source_segment": None,
            "destination_segment": None,
            "policy_allowed": None,
            "policy_reason": "network segmentation is not configured",
            "created_at": utc_now(),
        }
        port_value = payload.get("dst_port")
        if port_value not in (None, ""):
            if isinstance(port_value, bool) or not isinstance(port_value, int) or not 1 <= port_value <= 65535:
                raise ValueError("dst_port must be between 1 and 65535")
            if flow["protocol"] not in ("TCP", "UDP"):
                raise ValueError("dst_port requires TCP or UDP")
            flow["dst_port"] = port_value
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
        identity = None
        if flow["identity_id"] is not None:
            identity = self.storage.get_identity(flow["identity_id"])
        if flow["identity_id"] is not None and not identity:
            raise NotFoundError("telemetry identity not found")
        if flow["device_id"] is not None:
            device = self.storage.get_device(flow["device_id"])
            if not device:
                raise NotFoundError("telemetry device not found")
            if not flow["identity_id"] or device["identity_id"] != flow["identity_id"]:
                raise ValueError("telemetry device must belong to the supplied identity")
        segmentation = self._evaluate_firewall(flow, identity)
        if segmentation is not None:
            flow.update(segmentation)
        self.storage.create_flow(flow)
        self._publish_siem_event("network_flow", flow["id"], flow)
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
        if flow["policy_allowed"] is False:
            identity_mismatch = flow["policy_reason"].startswith("identity department")
            observed_mismatch = flow["allowed"]
            rule = (
                "firewall-policy-mismatch" if observed_mismatch
                else "segment-identity-mismatch" if identity_mismatch
                else "firewall-policy-deny"
            )
            severity = "high" if observed_mismatch or identity_mismatch else "medium"
            description = (
                "Observed network traffic conflicts with the simulated firewall policy"
                if observed_mismatch
                else f"Network traffic denied by simulated firewall policy: {flow['policy_reason']}"
            )
            alerts.append(self._create_security_alert(
                source="network_flow",
                rule=rule,
                severity=severity,
                description=description,
                details={
                    "flow_id": flow["id"],
                    "identity_id": flow["identity_id"],
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "dst_port": flow["dst_port"],
                    "source_segment": flow["source_segment"],
                    "destination_segment": flow["destination_segment"],
                    "observed_allowed": flow["allowed"],
                    "policy_reason": flow["policy_reason"],
                },
            ))
        return {"flow": flow, "alerts": alerts}

    def _evaluate_firewall(self, flow, identity):
        segments = self.storage.list_network_segments()
        if not segments:
            return None

        def find_segment(ip_value, source=False):
            address = ipaddress.ip_address(ip_value)
            for segment in segments:
                if address in ipaddress.ip_network(segment["cidr"]):
                    return segment["department"]
            return "Unassigned" if source else "External"

        source_segment = find_segment(flow["src_ip"], source=True)
        destination_segment = find_segment(flow["dst_ip"])
        reason = "default deny between network segments"
        mismatch = False
        if identity and (
            source_segment == "Unassigned"
            or identity["department"].casefold() != source_segment.casefold()
        ):
            mismatch = True
            reason = (
                f"identity department {identity['department']} does not match "
                f"source segment {source_segment}"
            )
        else:
            matching_rules = []
            role = identity["role"] if identity else None
            for rule in self.storage.list_firewall_rules():
                if not rule["enabled"]:
                    continue
                if rule["source_department"] not in ("*", source_segment):
                    continue
                if rule["destination_department"] not in ("*", destination_segment):
                    continue
                if rule["protocol"] not in ("ANY", flow["protocol"]):
                    continue
                if rule["destination_port"] is not None and rule["destination_port"] != flow["dst_port"]:
                    continue
                if "*" not in rule["roles"] and (role is None or role not in rule["roles"]):
                    continue
                matching_rules.append(rule)
            matching_rules.sort(key=lambda rule: (rule["priority"], rule["created_at"]))
            deny_rule = next(
                (rule for rule in matching_rules if rule["effect"] == "deny"),
                None,
            )
            allow_rule = next(
                (rule for rule in matching_rules if rule["effect"] == "allow"),
                None,
            )
            if deny_rule:
                policy_allowed = False
                reason = f"firewall rule {deny_rule['name']} denied traffic"
            elif (
                source_segment == destination_segment
                and source_segment not in ("Unassigned", "External")
            ):
                policy_allowed = True
                reason = "same-department segment traffic allowed by default"
            elif allow_rule:
                policy_allowed = True
                reason = f"firewall rule {allow_rule['name']} allowed traffic"
            else:
                policy_allowed = False
                reason = "no matching allow rule; cross-segment traffic is denied"
        if mismatch:
            policy_allowed = False
        return {
            "source_segment": source_segment,
            "destination_segment": destination_segment,
            "policy_allowed": policy_allowed,
            "policy_reason": reason,
        }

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
        self._publish_siem_event("detection", alert["id"], alert)
        self.storage.add_audit(
            "alert.created", {"alert_id": alert["id"], "flow_id": flow["id"], "rule": rule}
        )
        return alert

    def _create_security_alert(self, source, rule, severity, description, details):
        alert = {
            "id": uuid.uuid4().hex,
            "source": source,
            "rule": rule,
            "severity": severity,
            "description": description,
            "details": details,
            "acknowledged": False,
            "created_at": utc_now(),
        }
        self.storage.create_security_alert(alert)
        self._publish_siem_event("detection", alert["id"], alert)
        self.storage.add_audit(
            "security_alert.created",
            {"alert_id": alert["id"], "source": source, "rule": rule},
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
        return [self._add_device_trust_state(device) for device in self.storage.list_devices()]

    def list_auth_events(self):
        return self.storage.list_auth_events()

    def list_integrations(self, suricata_status=None, splunk_status=None):
        return integration_status(suricata_status, splunk_status)

    def record_network_event(self, event):
        if not self.storage.create_network_event(event):
            return {"inserted": False, "alerts": []}
        self._publish_siem_event("network_event", event["id"], event)
        alerts = []
        details = {
            "event_id": event["id"],
            "event_type": event["event_type"],
            "src_ip": event["src_ip"],
            "dest_ip": event["dest_ip"],
            "src_port": event["src_port"],
            "dest_port": event["dest_port"],
            "protocol": event["protocol"],
            "app_protocol": event["app_protocol"],
            "signature": event["signature"],
            "category": event["category"],
            "suricata_severity": event["severity"],
        }
        if event["event_type"] == "alert":
            severity = {1: "high", 2: "medium", 3: "low"}.get(
                event["severity"], "medium"
            )
            signature = event["signature"] or "Suricata signature alert"
            alerts.append(self._create_security_alert(
                source="suricata",
                rule="suricata-signature-alert",
                severity=severity,
                description=f"Suricata detected: {signature}",
                details=details,
            ))
        elif event["event_type"] == "anomaly":
            severity = {1: "high", 2: "medium", 3: "low"}.get(
                event["severity"], "medium"
            )
            description = event["signature"] or event["category"] or "Suricata network anomaly"
            alerts.append(self._create_security_alert(
                source="suricata",
                rule="suricata-network-anomaly",
                severity=severity,
                description=description,
                details=details,
            ))
        elif (
            event["event_type"] == "flow"
            and event["bytes_toserver"] is not None
            and event["bytes_toserver"] >= self.egress_alert_bytes
        ):
            details["bytes_toserver"] = event["bytes_toserver"]
            details["bytes_toclient"] = event["bytes_toclient"]
            alerts.append(self._create_security_alert(
                source="suricata",
                rule="suricata-high-egress-volume",
                severity="high",
                description="Suricata flow exceeded the configured outbound-volume threshold",
                details=details,
            ))
        return {"inserted": True, "alerts": alerts}

    def list_network_events(self):
        return self.storage.list_network_events()

    def list_flows(self):
        return self.storage.list_flows()

    def list_decisions(self):
        return self.storage.list_decisions()

    def list_alerts(self):
        return self.storage.list_alerts()

    def list_audit(self):
        return self.storage.list_audit()

    def summary(self):
        return self.storage.summary()

    def close(self):
        self.storage.close()
