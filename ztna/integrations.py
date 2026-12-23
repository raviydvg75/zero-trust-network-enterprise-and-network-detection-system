import os
from pathlib import Path


INTEGRATION_REQUIREMENTS = {
    "opnsense": (
        "OPNsense firewall",
        ("ZTN_OPNSENSE_URL", "ZTN_OPNSENSE_API_KEY", "ZTN_OPNSENSE_API_SECRET"),
    ),
    "suricata": (
        "Suricata IDS/IPS",
        ("ZTN_SURICATA_EVE_PATH",),
    ),
    "splunk": (
        "Splunk SIEM",
        ("ZTN_SPLUNK_HEC_URL", "ZTN_SPLUNK_HEC_TOKEN"),
    ),
    "keycloak": (
        "Keycloak identity provider",
        ("ZTN_KEYCLOAK_ISSUER", "ZTN_KEYCLOAK_CLIENT_ID", "ZTN_KEYCLOAK_CLIENT_SECRET"),
    ),
}


def integration_status(suricata_status=None, splunk_status=None):
    statuses = []
    for integration_id, (name, required_variables) in INTEGRATION_REQUIREMENTS.items():
        configured_variables = [
            variable for variable in required_variables
            if os.environ.get(variable, "").strip()
        ]
        configured = len(configured_variables) == len(required_variables)
        source_available = True
        if integration_id == "suricata" and configured:
            source = Path(os.environ["ZTN_SURICATA_EVE_PATH"])
            source_available = source.is_file() and os.access(source, os.R_OK)
        if integration_id == "suricata" and suricata_status is not None:
            connected = bool(suricata_status.get("connected"))
            if connected and suricata_status.get("remote_ingest_enabled") and not suricata_status.get("running"):
                detail = "Active · recently received authenticated EVE events"
            elif connected:
                detail = "Active · monitoring Suricata EVE JSON"
            else:
                detail = (
                    suricata_status.get("last_error")
                    or "Disconnected · waiting for a readable EVE log"
                )
        elif integration_id == "splunk" and splunk_status is not None:
            configured = bool(splunk_status.get("configured"))
            connected = bool(splunk_status.get("connected"))
            detail = splunk_status.get("detail", "Disconnected · waiting for delivery")
        elif not configured:
            connected = False
            detail = "Disconnected · configuration incomplete"
        elif not source_available:
            connected = False
            detail = "Disconnected · configured event source is unavailable"
        else:
            connected = False
            detail = "Disconnected · configuration present, connector not verified"
        statuses.append({
            "id": integration_id,
            "name": name,
            "configured": configured,
            "connected": connected,
            "status": "connected" if connected else "disconnected",
            "detail": detail,
            "required_variables": list(required_variables),
        })
    return statuses
