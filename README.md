# Zero Trust Network Enterprise and Network Detection System

A defensive Zero Trust access-control and network-log monitoring MVP. The
application evaluates identity and device posture, stores policy decisions,
supports department segmentation, ingests submitted network-flow records, and
can passively tail a local Suricata EVE JSON log to display events and generate
alerts.

This is a **functional prototype, not a production-ready commercial security
platform**. The firewall verdicts are simulated. Suricata must be installed
and configured separately on a network you are authorized to monitor. The app
does not capture packets, scan networks, enforce firewall rules, or connect to
Active Directory. Splunk HEC is supported as an optional outbound event sink;
OPNsense and Keycloak connectors are not implemented.

## Features

- Administrator-only dashboard login; registration is disabled.
- Salted scrypt password hashes, expiring sessions, email OTP recovery, and
  authenticated password changes.
- Persistent SQLite identity, device, policy, decision, alert, and audit data.
- Device posture checks and default-deny role/resource policies.
- Department CIDR segmentation and role-scoped firewall policy simulation.
- Searchable and paginated dashboard views, quick section navigation, filtered
  CSV exports for alerts, flows, and Suricata events, live refresh, lifecycle
  controls, policy management, alert acknowledgement, and audit history.
- Login-failure rate limiting and alerts for repeated administrator failures.
- Optional passive Suricata EVE JSON tailing with persistent file cursor,
  rotation/truncation handling, duplicate suppression, event normalization,
  signature/anomaly alerts, and configurable high-egress detection.
- Security headers, bounded JSON request bodies, safe database error messages,
  and structured request logging.
- Public liveness endpoint at `GET /api/health`.

## Architecture

```mermaid
flowchart LR
  Operator[Administrator] --> UI[Static dashboard]
  UI --> API[Python HTTP API]
  API --> Auth[Administrator session or API bearer token]
  API --> Core[Zero Trust policy and detection service]
  Core --> DB[(SQLite)]
  Sensor[Authorized Suricata sensor] --> EVE[Local EVE JSON log]
  EVE --> Tailer[Passive incremental log reader]
  Tailer --> Core
  Core --> Alerts[Alerts and audit history]
  Alerts --> UI
```

The server uses Python's standard library and SQLite; no third-party Python
packages are required. The dashboard is served from `static/index.html`.

## Run locally

Requires Python 3.10 or newer.

```sh
export ZTN_ADMIN_USERNAME='network-admin'
export ZTN_ADMIN_PASSWORD='use-a-unique-password-of-at-least-12-characters'
export ZTN_ADMIN_EMAIL='operator@example.com'  # optional
python3 -m ztna
```

Open `http://127.0.0.1:8080`. For a temporary database and alternate port:

```sh
ZTN_PORT=8091 ZTN_DB_PATH=/tmp/ztna-prototype.db \
  ZTN_ADMIN_USERNAME='network-admin' \
  ZTN_ADMIN_PASSWORD='use-a-unique-password-of-at-least-12-characters' \
  python3 -m ztna
```

The server binds to loopback by default. A fresh database requires both
`ZTN_ADMIN_USERNAME` and `ZTN_ADMIN_PASSWORD`; no default credentials or
registration flow exists. Initial credentials are not used to overwrite an
existing administrator. Passwords are stored as salted scrypt hashes.

### Monitor Suricata EVE logs

Configure Suricata on a sensor that monitors a network you are authorized to
observe, and enable its `eve-log` JSON output. Run this app on the same host,
or make the log available to it through an approved, read-only local mount.
Then set:

```sh
export ZTN_SURICATA_EVE_PATH=/var/log/suricata/eve.json
export ZTN_SURICATA_POLL_SECONDS=2
export ZTN_EGRESS_ALERT_BYTES=100000000
python3 -m ztna
```

The application tails appended JSON lines, resumes from a SQLite-persisted
cursor after restart, and handles file replacement or truncation. It retains
normalized event metadata rather than raw EVE records. Suricata `alert` and
`anomaly` events become security alerts; `flow` events at or above
`ZTN_EGRESS_ALERT_BYTES` generate high-egress alerts. The dashboard reports
whether the configured file is currently readable and shows recent events.
This integration is passive: it does not start Suricata, configure packet
capture, block traffic, or treat a configured-but-unreadable file as
connected.

For a sensor that cannot share a local file, the application also exposes a
dedicated authenticated HTTPS ingestion endpoint. Set an independent,
high-entropy `ZTN_INGEST_TOKEN` (do not reuse the administrator API token) on
the application, then configure an approved log forwarder to POST each EVE
JSON record to `/api/ingest/suricata` with
`Authorization: Bearer <ZTN_INGEST_TOKEN>`. The endpoint accepts one JSON
object per request, deduplicates identical records, and grants no dashboard or
administrative access. Use HTTPS and a trusted certificate for any traffic
outside loopback. The app considers this source active only when it has
received an authenticated event within the last five minutes.

For a Render deployment, use the included host-side forwarder on the Suricata
sensor; Render cannot read the sensor's local log file. On Debian/Parrot, install
Suricata and its open rules, then validate the configuration:

```sh
sudo apt install suricata
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml
```

Enable the EVE `flow` record under `outputs` → `eve-log` → `types` in
`/etc/suricata/suricata.yaml`:

```yaml
        - flow:
            enabled: yes
```

Keep the configured `alert` and `anomaly` event types enabled as well. Choose
the interface that actually carries traffic visible to this sensor. Start
Suricata in passive packet-capture mode (replace `wlp2s0` with that interface):

```sh
sudo suricata -c /etc/suricata/suricata.yaml -i wlp2s0
```

This command runs in the foreground and does not enable IPS or block traffic.
Confirm `/var/log/suricata/eve.json` is being written. A workstation usually
sees only its own traffic; monitor a gateway or authorized mirrored/SPAN/TAP
feed if broader network visibility is required.

In a second terminal, set the ingestion token from the Render service's
Environment settings without placing it in shell history, then start the
forwarder:

```sh
read -rsp 'Render ingestion token: ' ZTN_INGEST_TOKEN; export ZTN_INGEST_TOKEN; echo
python3 tools/forward_suricata_eve.py
```

The forwarder sends only new `flow`, `alert`, and `anomaly` lines over HTTPS,
keeps a private local cursor, waits for complete JSON lines, retries temporary
network/service errors, and stops on an invalid token or rejected record.
Keep this process running for live forwarding. Its cursor lets it resume after
a restart; the API deduplicates retried events. Use `--file` or
`ZTN_SURICATA_EVE_PATH` if the EVE file is elsewhere.

`GET /api/integrations` reports whether Suricata is active and whether Splunk
has accepted recent event deliveries.

### Other integration points

Configure the optional Splunk HTTP Event Collector (HEC) output by setting
these variables on the application host:

```sh
ZTN_SPLUNK_HEC_URL=https://splunk.example.com:8088/services/collector/event
ZTN_SPLUNK_HEC_TOKEN=<HEC token>
```

In Render, add both values under the service's **Environment** settings and
redeploy. Use a least-privilege HEC token, keep it in the hosting secret store
(never in the repository or a client command), and ensure the service can
reach Splunk over HTTPS with normal certificate verification. The HEC URL may
also be the collector base URL ending in `/services/collector` or the service
base URL; the application selects the event endpoint. When configured, the
application forwards normalized Suricata events, submitted network telemetry,
and detections. Events are stored in a SQLite outbox and retried with bounded
backoff after delivery failures. The dashboard reports connected only after a
successful recent HEC acknowledgement; a new telemetry or Suricata event
triggers the first connection attempt. This is one-way event export; it does
not query Splunk or provide search, dashboards, or incident response there.

| Product | Configuration | Status |
|---|---|---|
| OPNsense | `ZTN_OPNSENSE_URL`, `ZTN_OPNSENSE_API_KEY`, `ZTN_OPNSENSE_API_SECRET` | Not implemented; no API requests or firewall changes are made. |
| Splunk | `ZTN_SPLUNK_HEC_URL`, `ZTN_SPLUNK_HEC_TOKEN` | Implemented one-way HEC event export over verified HTTPS. |
| Keycloak | `ZTN_KEYCLOAK_ISSUER`, `ZTN_KEYCLOAK_CLIENT_ID`, `ZTN_KEYCLOAK_CLIENT_SECRET` | Not implemented; local administrator login remains active. |
| Suricata | `ZTN_SURICATA_EVE_PATH` or `ZTN_INGEST_TOKEN` | Implemented passive EVE ingestion from a local file or authenticated HTTPS forwarder. |

Do not set credentials for unimplemented adapters unless you have an
operational reason to keep them in the hosting secret store.

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `ZTN_HOST` | `127.0.0.1`, or `0.0.0.0` when `PORT` is set | Bind address |
| `ZTN_PORT` | `PORT`, otherwise `8080` | Local HTTP port; hosting platforms can provide `PORT` |
| `ZTN_DB_PATH` | `data/ztna.db` | SQLite database location |
| `ZTN_API_TOKEN` | unset | Optional shared bearer token; at least 32 non-whitespace ASCII characters |
| `ZTN_INGEST_TOKEN` | unset | Separate 32+ character token for authenticated remote Suricata event ingestion |
| `ZTN_SPLUNK_HEC_URL` | unset | HTTPS Splunk HEC base URL or `/services/collector/event` endpoint |
| `ZTN_SPLUNK_HEC_TOKEN` | unset | Splunk HEC token; required together with `ZTN_SPLUNK_HEC_URL` |
| `ZTN_COOKIE_SECURE` | unset | Set to `1` behind an HTTPS-terminating reverse proxy; required for non-loopback binds |
| `ZTN_ADMIN_USERNAME` | unset | Initial administrator username |
| `ZTN_ADMIN_PASSWORD` | unset | Initial administrator password, 12–256 characters |
| `ZTN_ADMIN_EMAIL` | unset | Optional recovery email |
| `ZTN_SMTP_HOST` | unset | SMTP server for password recovery |
| `ZTN_SMTP_PORT` | `587` or `465` | SMTP port; default depends on TLS mode |
| `ZTN_SMTP_FROM` | unset | SMTP sender |
| `ZTN_SMTP_USERNAME` / `ZTN_SMTP_PASSWORD` | unset | Optional SMTP credentials; configure as a pair |
| `ZTN_SMTP_SSL` | unset | `1` for implicit TLS |
| `ZTN_SMTP_STARTTLS` | enabled unless implicit TLS | `0` to disable STARTTLS |
| `ZTN_EGRESS_ALERT_BYTES` | `100000000` | Egress threshold, in bytes, for submitted telemetry and Suricata flow events |
| `ZTN_SURICATA_EVE_PATH` | unset | Local Suricata EVE JSON file to tail |
| `ZTN_SURICATA_POLL_SECONDS` | `2` | EVE file polling interval; `0.1`–`300` seconds |

For remote use, provide HTTPS at a trusted reverse proxy or hosting platform.
The built-in server itself is plain HTTP and must not be exposed directly to
the public internet. When binding beyond loopback, configure both a strong
`ZTN_API_TOKEN` and `ZTN_COOKIE_SECURE=1`. The bearer token is a shared
administrator-level secret, not a scoped identity system.

## API

All JSON write requests require `Content-Type: application/json`. Protected
endpoints accept the administrator session cookie or, when configured,
`Authorization: Bearer <ZTN_API_TOKEN>`. `GET /api/health` and
`GET /api/auth/status` are public. The API token grants broad operator access;
keep it secret and rotate it by changing the environment variable.
`POST /api/ingest/suricata` is intentionally separate: it accepts only
`ZTN_INGEST_TOKEN` and does not accept administrator cookies or `ZTN_API_TOKEN`.

| Method and path | Purpose |
|---|---|
| `GET /api/health` | Public liveness check |
| `GET /api/auth/status` | Public administrator/session and recovery status |
| `POST /api/auth/login`, `POST /api/auth/logout` | Start/end administrator session |
| `GET /api/auth/account`, `GET /api/auth/events` | Administrator account and recent authentication events |
| `POST /api/auth/update-email`, `POST /api/auth/change-password` | Manage recovery email or password |
| `POST /api/auth/forgot-password`, `POST /api/auth/reset-password` | Email OTP recovery |
| `GET /api/summary` | Dashboard counts |
| `GET /api/identities`, `POST /api/identities` | List/create identities |
| `PATCH /api/identities/{id}` | Update identity details or deactivate/reactivate it |
| `POST /api/identities/{id}/access` | Update a role and department assignment |
| `GET /api/devices`, `POST /api/devices` | List/enroll devices |
| `PATCH /api/devices/{id}` | Update posture or deactivate/reactivate a device |
| `GET /api/policies`, `POST /api/policies` | List/create persistent access policies |
| `PATCH /api/policies/{id}`, `DELETE /api/policies/{id}` | Update/disable or remove an access policy |
| `GET /api/roles` | List available roles |
| `GET /api/network/segments`, `POST /api/network/segments` | List/create non-overlapping department CIDRs |
| `GET /api/network/firewall-rules`, `POST /api/network/firewall-rules` | List/create firewall simulation rules |
| `POST /api/access/decisions` | Evaluate identity, device, resource, and policy |
| `POST /api/telemetry`, `GET /api/flows` | Submit telemetry and view recent submitted flows |
| `POST /api/ingest/suricata` | Ingest one authenticated Suricata EVE JSON record using `ZTN_INGEST_TOKEN` |
| `GET /api/network/events` | View recent normalized Suricata EVE events |
| `GET /api/ingestion/status`, `GET /api/integrations` | Read sensor ingestion and integration status |
| `GET /api/alerts`, `POST /api/alerts/{id}/ack` | List and acknowledge detections |
| `GET /api/decisions`, `GET /api/audit` | Read access decisions and audit events |

Example identity registration:

```sh
curl -sS -X POST http://127.0.0.1:8080/api/identities \
  -H 'Content-Type: application/json' \
  -d '{"name":"Alex Operator","email":"alex@example.test","role":"analyst"}'
```

### Access policy behavior

`config/policies.json` seeds policy rows the first time a database is
initialized. Thereafter, policy changes are stored in SQLite and survive
restarts; edits to the JSON seed file do not overwrite existing database
policies. Access is denied when the identity is inactive, the device is
inactive or has unacceptable posture, or no enabled allow policy matches.
Matching deny rules take precedence.

Department firewall rules are a policy simulator. Traffic crossing configured
department segments is denied unless an enabled matching allow rule exists;
the simulator does not alter traffic or configure a real firewall.

## Database and backups

SQLite tables include identities, devices, access policies, department
segments, firewall simulation rules, access decisions, submitted telemetry,
normalized network events, security alerts, flow alerts, authentication
events, administrator state, system configuration, and audit events. Schema
initialization applies additive migrations to existing databases.

Back up a live database using SQLite's online backup API:

```sh
python3 -c 'import sqlite3; source=sqlite3.connect("data/ztna.db"); target=sqlite3.connect("ztna-backup.db"); source.backup(target); target.close(); source.close()'
```

Keep backups encrypted and access-restricted. Test restores before relying on
them. The application does not currently schedule backups or implement
retention/archival policies for high-volume event data.

## Render deployment

The repository includes `render.yaml` for a paid Render web service and
persistent disk. The service uses the assigned `PORT`, binds to `0.0.0.0`,
sets secure cookies for HTTPS, and checks `/api/health`. The blueprint
generates the API token, remote ingestion token, and initial administrator
password; provide the administrator username during blueprint setup. Add SMTP variables in the
Render dashboard if password recovery is needed.

Deploy using the Render Blueprint flow and review generated secrets in the
service's environment settings. Confirm the health check succeeds, then sign
in with the configured username and generated password. Keep the SQLite path
on the mounted disk (`/var/data/ztna.db`) and back it up separately.

Render's free web-service filesystem is ephemeral and cannot satisfy this
blueprint's persistent SQLite requirement. For production, also configure
team access controls, secret rotation, backups, monitoring, log retention,
network restrictions, and a vetted HTTPS front end. A Suricata EVE file on a
private/on-premises sensor is not automatically available to a Render service;
secure remote log forwarding is not implemented here.

## Testing

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q ztna tests
```

Tests cover authentication and recovery, authorization, policy and identity
lifecycle, device posture, segmentation, telemetry, alerting and
acknowledgement, schema migration, API endpoints, incremental Suricata file
ingestion, and resumable host-side EVE forwarding.

## Limitations

- This is a starting MVP, not a commercial or production-ready security
  product; conduct an independent security and operational review before
  deployment.
- Only a single administrator account is supported. Application identities
  and roles are policy inputs, not federated users.
- Suricata integration is limited to local EVE JSON file tailing and the
  authenticated HTTPS event-ingest endpoint. No packet capture, remote syslog
  listener, OPNsense API client, or Keycloak authentication connector is
  active. Splunk support is one-way HEC export, not a search or query client.
- Network detections are limited to Suricata alert/anomaly events and a
  configurable flow egress threshold, plus the built-in prototype detections.
  Detection quality depends on the configured sensor, rules, event quality,
  and tuning.
- Firewall decisions are simulated and do not enforce traffic policy.
- The built-in web server is not a production server; use a trusted HTTPS
  reverse proxy/platform and restrict administrative access.
- Database maintenance, high availability, multi-tenant separation, event
  retention, and automated backup/restore workflows remain future work.
