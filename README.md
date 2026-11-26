# siem-dashboard
A small SIEM built with Python, FastAPI and React: collects logs over syslog or file tailing, normalizes them, correlates events with YAML detection rules, and shows alerts, timelines and investigation pivots in a web dashboard.

# Mini SIEM

A compact Security Information and Event Management system for learning how SIEMs work and for monitoring small environments. It collects logs, normalizes them into a common schema, correlates events into alerts with a rule engine, and gives analysts a web console for investigation.

## Features

- **Log ingestion**: UDP and TCP syslog (RFC 3164 and 5424, including octet-counted framing), file tailing that survives log rotation, and an HTTP ingest endpoint
- **Pluggable parsers** for syslog, JSON application logs, SSH authentication events and firewall logs, all normalized to one event schema
- **Correlation engine**: YAML rules for thresholds, ordered sequences ("5 failed logins, then a success"), and distinct-value counting (port scans, password spraying), with risk scoring
- **Alert fatigue controls**: repeat triggers are grouped into one alert, notifications go out only above a severity threshold, and analysts can disable rules or tune their sensitivity from the UI
- **Notifications** to email, Slack or any webhook
- **Anomaly detection** against a rolling baseline, plus detection of escalating sources
- **Web dashboard**: event timeline, severity and event-type charts, source-by-type heatmap, attack-origin map, and drill-down filtering
- **Investigation tools**: a search language (`user:root ip:10.0.0.5 sev>=high -type:generic`), one-click pivots on any IP or user, and CSV/JSON export
- **Security basics**: JWT authentication, admin and analyst roles, login throttling, and CSV formula-injection protection

## Quick start

```bash
pip install -r requirements.txt
SIEM_ADMIN_PASSWORD='choose-a-password' python -m siem.server --demo
```

Open http://127.0.0.1:8000 and sign in as `admin`. The `--demo` flag loads sample traffic with an SSH brute-force compromise and a port scan, so every screen has data.

To collect real logs, run with `--syslog` (listens on port 5514) or `--tail /path/to/file.log`.

## Tech stack

Python 3.10+, FastAPI, SQLite, React and Chart.js. React and Chart.js are bundled locally, so the dashboard needs no internet access.

## Status and scope

This is a learning and small-scale project, not a replacement for a production SIEM. It runs as a single process on SQLite, keeps partially matched rule state in memory only, and uses basic password authentication. See the "Limits to understand" section for details.

## Testing

```bash
python -m pytest tests
```
