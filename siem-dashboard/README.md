# Mini SIEM

A small but complete Security Information and Event Management system: it collects logs over syslog or from files, normalizes them, stores them, correlates events into alerts with a rule engine, and gives analysts a web console to investigate.

```
 firewalls / hosts / apps                                     analysts
   │ syslog UDP+TCP :5514   file tail                            │ browser
   ▼                        ▼                                    ▼
┌──────────┐   ┌─────────┐   ┌───────────┐   ┌────────┐   ┌─────────────────┐
│ receiver │──▶│ parsers │──▶│  SQLite   │◀──│ FastAPI│◀──│ React dashboard │
└──────────┘   │normalize│   │  events   │   │ + JWT  │   └─────────────────┘
               └────┬────┘   │  alerts   │   └───▲────┘
                    │        └───────────┘       │
                    ▼              ▲        rules.yaml
              ┌───────────┐  ┌─────┴─────┐  (hot-reloaded)
              │ correlation│─▶│  alerts   │──▶ webhook / Slack / email
              │   engine   │  │ group+dedup│
              └───────────┘  └───────────┘
```

## Quick start

```bash
pip install -r requirements.txt
SIEM_ADMIN_PASSWORD='choose-a-password' python -m siem.server --demo
# open http://127.0.0.1:8000 and sign in as admin
```

`--demo` loads two hours of generated traffic containing an SSH brute-force-then-compromise and a port scan, so every screen has something to show. Without it, point real sources at the server:

| Option | Purpose |
|---|---|
| `--syslog` | Listen for syslog on UDP and TCP port 5514 (configurable). Supports RFC 3164, RFC 5424, newline-delimited and octet-counted TCP. |
| `--tail /var/log/auth.log` | Follow a file (repeatable). Survives log rotation. |
| `--rules`, `--config`, `--db` | Paths to rules, settings and the SQLite database. |

Send test logs: `logger -n 127.0.0.1 -P 5514 -d "Failed password for root from 203.0.113.9 port 22 ssh2"`

The first start creates user `admin`. Set `SIEM_ADMIN_PASSWORD` to choose its password, otherwise a random one is printed once. Set `SIEM_SECRET` to pin the JWT signing key (otherwise one is generated and stored in the database). Admins can add analysts with `POST /api/users`.

## SIEM concepts used here

**Log aggregation and normalization.** Every source speaks its own dialect. Parsers (`siem/parsers.py`) turn each line into one `Event` with the same fields: timestamp (UTC), event type, severity, source/destination IP, user, host, message, raw line, tags. Everything downstream (search, rules, charts) only knows this schema. To support a new format, subclass `Parser` and add it to `PARSERS`.

**Correlation.** One failed login means nothing; five failures from an external address followed by a success from the same address is an incident. The engine (`siem/engine.py`) groups events by an entity (source IP, user, host), keeps a sliding time window per group, and checks each rule's ordered steps against it. It uses *event* time rather than arrival time, so replaying old logs behaves the same as live traffic.

**Risk scoring.** An alert's risk starts at the rule's base score and rises by up to 15 for evidence beyond the minimum needed to fire.

**Alert fatigue controls.** (1) Repeat triggers of the same rule against the same entity within the cooldown update one alert (count, last seen, evidence) rather than creating new ones or notifying again. (2) Only alerts at or above `min_notify_severity` go to email/Slack/webhook. (3) Analysts can disable a rule or change its sensitivity from the UI without editing files.

**Anomaly detection.** Event volume is bucketed and compared with a rolling baseline: a bucket is flagged when it is at least 3 noise-floor units above the mean (noise floor = the larger of the standard deviation and √mean, so low-volume series don't false-alarm). Flagged buckets are replaced by the baseline in the history so a sustained attack doesn't become "normal". Separately, *escalating sources* compares each IP's suspicious activity in the latest half of the range with the half before.

## Writing rules

Rules live in `rules.yaml` (or the Rules page, admin only) and reload immediately.

```yaml
- id: ssh-bruteforce-then-success
  name: Successful login after SSH brute force
  severity: critical        # informational | low | medium | high | critical
  risk: 85                  # 0-100 base score
  group_by: source_ip       # or user, dest_ip, source_host, or a list
  window: 10m               # 30s, 5m, 2h, 1d
  steps:                    # ordered; one step = simple threshold
  - match: {event_type: failed_login, external: true}
    count: 5
  - match: {event_type: successful_login}
```

Match conditions: `field: value`, `field: [a, b]` (any of), `field__contains: text`, `external: true|false` (source IP outside `internal_networks`), `min_severity: high`. Fields are the schema fields plus any `key:value` tag, such as `dport`. Add `distinct: dport` to a step to count *different* values (port scans, password spraying) instead of events.

Included rules: SSH brute force then success, failed-login burst, port scan, password spraying, sensitive file read via sudo, external root login.

## Investigating

- **Search** accepts `user:alice ip:10.0.0.5 src:… dst:… host:… type:failed_login sev>=high -type:generic dport:22 "free text"` with `*` wildcards and `-` to exclude.
- **Pivots**: click any IP or user anywhere to open *Investigate* with its activity summary, related accounts or addresses, alerts, and event timeline. Click chart slices, heatmap cells or timeline points to filter or zoom.
- **Export** the current filter as CSV or JSON. CSV cells beginning with `=`, `+`, `-` or `@` are prefixed with `'` so attacker-controlled log text can't run as a spreadsheet formula.

## Alert delivery

Set channels in `config.yaml`; secrets can come from the environment (`"${SLACK_WEBHOOK_URL}"`). Unset variables disable the channel.

| Channel | Config |
|---|---|
| Webhook | `alerting.webhook.url` receives `{"type":"siem_alert","alert":{…}}` |
| Slack | `alerting.slack.webhook_url` (incoming webhook) |
| Email | `alerting.email` SMTP settings, with STARTTLS |

A failing channel is logged and never blocks the others or ingestion.

## API summary

All endpoints except login and health need `Authorization: Bearer <token>`. Interactive docs: `/docs`.

| Endpoint | Role | Purpose |
|---|---|---|
| `POST /api/auth/login` | – | Returns a JWT (8 h). Five failures lock that user+client for five minutes. |
| `GET /api/events` | analyst | Search with `range`, `start`/`end`, `q`, `ip`, `user`, `event_type`, `min_severity`, paging |
| `GET /api/events/{id}`, `/api/events/export` | analyst | Details; CSV/JSON export |
| `GET /api/stats/{summary,timeline,heatmap,geo,escalating}` | analyst | Aggregations for the dashboard |
| `GET /api/pivot/{ip\|user}/{value}` | analyst | Entity investigation |
| `GET/PATCH /api/alerts`, `/api/alerts/{id}` | analyst | Triage: open → acknowledged → closed |
| `GET /api/rules`, `PUT /api/rules/{id}/tuning` | analyst | View; enable/disable and sensitivity |
| `POST/PUT/DELETE /api/rules` | admin | Rule management (validated before saving) |
| `POST /api/ingest` | admin | Submit raw log lines over HTTP |
| `GET/POST /api/users` | admin | User management |

## Example: catching a compromise

The demo data contains this sequence from `203.0.113.50`: twelve failed SSH logins over about two minutes against `root`, `admin` and `ubuntu`, then `Accepted password for admin`, then `sudo cat /etc/shadow`.

1. *Failed-login burst* fires after the 8th failure (high).
2. *Successful login after SSH brute force* fires when the success arrives (critical, risk 92). Each failure alone is noise; the order and the shared source are the signal.
3. *Sensitive file read via sudo* fires on the `/etc/shadow` access (high).
4. An analyst opens the critical alert, sees the 13 evidence events, pivots on the IP to confirm nothing else is connected, pivots on `admin` to see what the account did next, exports the events, and closes the alert.

A second scenario, `198.51.100.7` hitting 40 different ports in 30 seconds, triggers the port-scan rule twice; those two triggers appear as **one** alert with a trigger count of 2.

## Limits to understand

- **Garbage in, garbage out.** A SIEM only detects what its logs record. Missing sources, wrong clocks, or unparsed formats are blind spots, and a rule is only as good as its thresholds. Expect to tune against your own baseline.
- **Rules detect known patterns.** The anomaly view helps with volume changes, not with a careful attacker who stays under thresholds.
- **Scale.** SQLite on one node is suitable for labs and small environments (thousands of events per second at best, retention measured in weeks). Beyond that, move to PostgreSQL or a search engine; the storage layer is isolated in `siem/storage.py`.
- **Engine state is in memory.** A restart forgets partially matched sequences (stored alerts are kept).
- **Transport.** Syslog over UDP is unauthenticated and lossy; TCP here is unencrypted. Don't expose receivers to untrusted networks. For production, put the API behind a TLS reverse proxy and use a TLS-capable forwarder for logs.
- **Timestamps.** RFC 3164 lines carry no year or time zone; they're read as UTC in the current year.
- **Geolocation** uses placeholder locations for the two demo IPs unless `GEOIP_DB` points at a GeoLite2 City database. The map is a plain latitude/longitude grid without a basemap.
- **Authentication** is basic: password login with JWTs, two roles, no MFA or SSO.

## How it compares

| | Mini SIEM | Splunk (Enterprise Security) | Elastic Stack (Elastic Security) | ArcSight (OpenText) |
|---|---|---|---|---|
| Storage and search | SQLite, small scale | Proprietary indexers, SPL query language, horizontal scale | Elasticsearch, distributed | Dedicated event store, enterprise scale |
| Correlation | YAML sequence/threshold/distinct rules | Correlation searches, risk-based alerting | Detection rules (query, threshold, sequence, ML jobs) | Long-established real-time correlation engine |
| Ingestion | Syslog, file tail, HTTP | Forwarders, hundreds of apps and add-ons | Beats, Elastic Agent, integrations | SmartConnectors |
| Operations | Single process | Large ecosystem, case management, SOAR | Open ecosystem, case management | Enterprise SOC tooling |

The commercial platforms add what this project deliberately leaves out: horizontal scaling, vendor-maintained parsers and detection content, threat-intelligence feeds, UEBA, case management and orchestration, compliance reporting, and support. What it does show is the core loop all of them share: **collect → normalize → store → correlate → alert → investigate**.

## Where a SIEM fits in a SOC

1. **Telemetry** from endpoints, network, identity and cloud is forwarded to the SIEM.
2. **Detection**: correlation rules and anomaly detection raise alerts.
3. **Triage (tier 1)**: analysts acknowledge alerts, check evidence, and discard false positives. Tuning feeds back into rules.
4. **Investigation (tier 2)**: pivot on entities, build a timeline, scope the incident.
5. **Response**: containment (block the IP, disable the account) happens in other tools, with the SIEM as the record. Closed alerts and exports feed the incident report and post-incident review.
6. **Improvement**: every incident should end with a new or tuned rule and any missing log source added.

## Project layout

```
siem/          parsers, storage, rules, engine, alerts, analytics, pipeline, receiver, server
web/           index.html, src/app.jsx (source), app.js (compiled), vendor/ (React, Chart.js)
tools/         generate_logs.py (sample attacks)
tests/         pytest suite (+ optional jsdom UI smoke test)
rules.yaml  config.yaml
```

Run the tests with `python -m pytest tests`. After editing `web/src/app.jsx`, run `web/build.sh`.
