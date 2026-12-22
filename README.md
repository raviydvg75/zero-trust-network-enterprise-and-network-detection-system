# Zero Trust Network Enterprise and Network Detection System

A defensive, local-first MVP for evaluating identity and device posture, making
deny-by-default access decisions, ingesting network-flow telemetry, detecting
basic suspicious activity, and reviewing alerts and audit events.

This is a functional starting point, **not a production-ready enterprise
security platform**. It has no user login, TLS termination, distributed
deployment, or external telemetry collector. Keep it on a trusted host and put
appropriate authentication, HTTPS, storage protection, monitoring, and
operational controls in place before adapting it for a shared environment.

## Requirements and run

- Python 3.10 or newer; runtime and tests use only the Python standard library.

```sh
python3 -m ztna
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). The default SQLite
database is `data/ztna.db`; set `ZTN_DB_PATH` to change it. The server binds to
loopback by default. To listen on a non-loopback interface, configure a
`ZTN_API_TOKEN` with at least 32 non-whitespace ASCII characters. Generate a
random token with
`python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`. Every API
request other than the static dashboard requires
`Authorization: Bearer <token>` when a token is configured. Enter the token in
the dashboard to load protected API data and acknowledge alerts. The server
speaks plain HTTP: only bind it to a trusted isolated network, or place it
behind an HTTPS-terminating reverse proxy before remote use. Never expose the
built-in HTTP server directly to the public internet. The token is a single
shared secret, not a replacement for user authentication, HTTPS, or a real
deployment's access controls.

Optional settings:

| Variable | Default | Purpose |
| --- | --- | --- |
| `ZTN_HOST` | `127.0.0.1` | Address to bind; non-loopback requires a 32-character token |
| `ZTN_PORT` | `8080` | HTTP port |
| `ZTN_DB_PATH` | `data/ztna.db` | SQLite database path |
| `ZTN_API_TOKEN` | unset | Bearer token required for API requests when set |
| `ZTN_EGRESS_ALERT_BYTES` | `100000000` | Outbound byte threshold for a high-egress alert |

## API

All request and response bodies use JSON. Create records and submit telemetry
with `Content-Type: application/json`.

When `ZTN_API_TOKEN` is set, include `Authorization: Bearer <token>` with each
API request, including the examples below.

| Method and path | Purpose |
| --- | --- |
| `GET /api/health` | Liveness and service name |
| `GET /api/summary` | Identity, device, alert, and recent-flow counts |
| `GET /api/policies` | Active policy configuration |
| `GET /api/identities`, `POST /api/identities` | List or register an identity |
| `GET /api/devices`, `POST /api/devices` | List or register a device and posture |
| `POST /api/access/decisions` | Evaluate access using identity, device, resource, and policy |
| `POST /api/telemetry` | Ingest one network-flow event and run detections |
| `GET /api/alerts` | Review generated alerts |
| `POST /api/alerts/{id}/ack` | Acknowledge an alert |
| `GET /api/audit` | Review recent audit events |

Example:

```sh
curl -sS -X POST http://127.0.0.1:8080/api/identities \
  -H 'Content-Type: application/json' \
  -d '{"name":"Alex Operator","email":"alex@example.test","role":"analyst"}'
```

Use the returned identity `id` to register a device:

```sh
curl -sS -X POST http://127.0.0.1:8080/api/devices \
  -H 'Content-Type: application/json' \
  -d '{"identity_id":"IDENTITY_ID","compliant":true,"encrypted":true,"risk_score":12}'
```

Access is granted only when the identity is active, its device belongs to it
and is compliant, encrypted, below the configured risk ceiling, and an
explicit policy allows the requested role/resource. Missing identities,
devices, or matching policies are denied. Decisions and write operations are
recorded in the audit log.

Telemetry currently detects denied network flows and outbound volume at or
above `ZTN_EGRESS_ALERT_BYTES`. This threshold-based detection is illustrative;
it is not a substitute for tuned detections or investigation.

## Policies

Policies are read from `config/policies.json` on startup. A policy explicitly
matches a resource and one or more roles. No matching allow policy means deny.
Restart the service after changing the policy file.

## Tests

```sh
python3 -m unittest discover -s tests -v
```
