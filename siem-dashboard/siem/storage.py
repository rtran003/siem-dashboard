"""SQLite store: events, alerts, users, rule tuning and settings.
Includes a small analyst query language (see build_where) shared by every endpoint."""
from __future__ import annotations
import json
import re
import sqlite3
import threading

from .models import Event, SEVERITY_RANK

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, event_type TEXT NOT NULL,
  severity TEXT NOT NULL, severity_rank INTEGER NOT NULL, message TEXT,
  source_host TEXT, source_ip TEXT, dest_ip TEXT, user TEXT,
  raw TEXT, parser TEXT, tags TEXT
);
CREATE INDEX IF NOT EXISTS idx_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_src ON events(source_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_dst ON events(dest_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_user ON events(user, timestamp);
CREATE INDEX IF NOT EXISTS idx_type ON events(event_type, timestamp);
CREATE INDEX IF NOT EXISTS idx_sev ON events(severity_rank, timestamp);
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY, rule_id TEXT, rule_name TEXT, severity TEXT, severity_rank INTEGER, risk INTEGER,
  group_key TEXT, fingerprint TEXT, status TEXT DEFAULT 'open', first_seen TEXT, last_seen TEXT,
  count INTEGER DEFAULT 1, event_ids TEXT, summary TEXT, notified INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alert_fp ON alerts(fingerprint, status, last_seen);
CREATE INDEX IF NOT EXISTS idx_alert_ts ON alerts(last_seen);
CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rule_tuning (rule_id TEXT PRIMARY KEY, enabled INTEGER DEFAULT 1, sensitivity REAL DEFAULT 1.0);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
"""
_COLS = ("id", "timestamp", "event_type", "severity", "severity_rank", "message",
         "source_host", "source_ip", "dest_ip", "user", "raw", "parser", "tags")
_GROUPABLE = ("event_type", "severity", "source_ip", "dest_ip", "user", "source_host", "parser")

# ---- query language: user:alice ip:10.0.0.5 type:failed_login sev>=high -type:generic "free text" dport:22
_TOKEN = re.compile(r'(-?)(?:(\w+)(>=|:)("[^"]*"|\S+)|("[^"]*"|\S+))')
_QFIELDS = {"type": "event_type", "src": "source_ip", "dst": "dest_ip", "user": "user",
            "host": "source_host", "parser": "parser"}


def _eq_or_like(col: str, val: str, neg: bool):
    expr = f"COALESCE({col},'')"
    cond, arg = (f"{expr} LIKE ?", val.replace("*", "%")) if "*" in val else (f"{expr} = ?", val)
    return (f"NOT ({cond})" if neg else cond), [arg]


def build_where(start=None, end=None, source_ip=None, dest_ip=None, ip=None, user=None, event_type=None,
                event_types=None, min_severity=None, host=None, text=None, q=None):
    w, a = [], []
    for col, val in (("source_ip", source_ip), ("dest_ip", dest_ip), ("user", user),
                     ("event_type", event_type), ("source_host", host)):
        if val:
            w.append(f"{col} = ?"); a.append(val)
    if ip:
        w.append("(source_ip = ? OR dest_ip = ?)"); a += [ip, ip]
    if event_types:
        w.append(f"event_type IN ({','.join('?' * len(event_types))})"); a += list(event_types)
    if start: w.append("timestamp >= ?"); a.append(start)
    if end: w.append("timestamp <= ?"); a.append(end)
    if min_severity: w.append("severity_rank >= ?"); a.append(SEVERITY_RANK[min_severity])
    if text: w.append("(message LIKE ? OR raw LIKE ?)"); a += [f"%{text}%"] * 2
    for neg, field, op, val, bare in _TOKEN.findall(q or ""):
        neg = bool(neg); val = val.strip('"'); bare = bare.strip('"')
        if bare or (field not in _QFIELDS and field not in ("sev", "severity", "ip") and op == ">="):
            term = bare or f"{field}{op}{val}"
            c = "(message LIKE ? OR raw LIKE ?)"
            w.append(f"NOT {c}" if neg else c); a += [f"%{term}%"] * 2
        elif field in ("sev", "severity"):
            cond, arg = ("severity_rank >= ?", SEVERITY_RANK.get(val.lower(), 0)) if op == ">=" else ("severity = ?", val.lower())
            w.append(f"NOT ({cond})" if neg else cond); a.append(arg)
        elif field == "ip":
            c = "(COALESCE(source_ip,'') = ? OR COALESCE(dest_ip,'') = ?)"
            w.append(f"NOT {c}" if neg else c); a += [val, val]
        elif field in _QFIELDS:
            c, args = _eq_or_like(_QFIELDS[field], val, neg); w.append(c); a += args
        else:  # unknown field -> look in tags (e.g. dport:22, prog:sshd)
            c = "COALESCE(tags,'') LIKE ?"
            w.append(f"NOT ({c})" if neg else c); a.append(f'%"{field}:{val}"%')
    return (" WHERE " + " AND ".join(w) if w else ""), a


class EventStore:
    def __init__(self, path: str = "siem.db"):
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)

    # ---- helpers
    def _all(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def _run(self, sql, args=()):
        with self._lock, self.conn:
            self.conn.execute(sql, args)

    @staticmethod
    def _event_row(d):
        d["tags"] = json.loads(d.get("tags") or "[]"); d.pop("severity_rank", None); return d

    # ---- events
    def insert_many(self, events: list[Event]) -> int:
        rows = [(e.id, e.timestamp, e.event_type, e.severity, SEVERITY_RANK.get(e.severity, 0), e.message,
                 e.source_host, e.source_ip, e.dest_ip, e.user, e.raw, e.parser, json.dumps(e.tags))
                for e in events]
        with self._lock, self.conn:
            self.conn.executemany(f"INSERT OR IGNORE INTO events ({','.join(_COLS)}) VALUES ({','.join('?' * len(_COLS))})", rows)
        return len(rows)

    def query(self, limit=100, offset=0, **f) -> list[dict]:
        where, args = build_where(**f)
        rows = self._all(f"SELECT * FROM events{where} ORDER BY timestamp DESC LIMIT ? OFFSET ?", (*args, limit, offset))
        return [self._event_row(r) for r in rows]

    def count(self, **f) -> int:
        where, args = build_where(**f)
        return self._all(f"SELECT COUNT(*) AS n FROM events{where}", args)[0]["n"]

    def get_event(self, event_id: str):
        rows = self._all("SELECT * FROM events WHERE id = ?", (event_id,))
        return self._event_row(rows[0]) if rows else None

    def events_by_ids(self, ids: list[str]) -> list[dict]:
        out = []
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            out += self._all(f"SELECT * FROM events WHERE id IN ({','.join('?' * len(chunk))}) ORDER BY timestamp", chunk)
        return [self._event_row(r) for r in out]

    def count_by(self, column: str, limit=None, skip_null=False, **f) -> dict:
        if column not in _GROUPABLE:
            raise ValueError("unsupported column")
        where, args = build_where(**f)
        if skip_null:
            where += (" AND " if where else " WHERE ") + f"{column} IS NOT NULL"
        sql = f"SELECT {column} AS k, COUNT(*) AS n FROM events{where} GROUP BY {column} ORDER BY n DESC" + (f" LIMIT {int(limit)}" if limit else "")
        return {r["k"]: r["n"] for r in self._all(sql, args)}

    def timeline(self, bucket: int, **f) -> list[tuple[int, int]]:
        where, args = build_where(**f)
        rows = self._all(f"SELECT CAST(strftime('%s', timestamp) AS INTEGER) / ? * ? AS b, COUNT(*) AS n FROM events{where} GROUP BY b ORDER BY b",
                         (bucket, bucket, *args))
        return [(r["b"], r["n"]) for r in rows]

    def cross_tab(self, x: str, y: str, nx=10, ny=10, **f) -> dict:
        xs = list(self.count_by(x, limit=nx, skip_null=True, **f)); ys = list(self.count_by(y, limit=ny, skip_null=True, **f))
        if not xs or not ys:
            return {"x": xs, "y": ys, "cells": []}
        where, args = build_where(**f)
        cond = f"{x} IN ({','.join('?' * len(xs))}) AND {y} IN ({','.join('?' * len(ys))})"
        rows = self._all(f"SELECT {x} AS x, {y} AS y, COUNT(*) AS n FROM events{where}{' AND ' if where else ' WHERE '}{cond} GROUP BY 1, 2", (*args, *xs, *ys))
        return {"x": xs, "y": ys, "cells": rows}

    def time_bounds(self, **f):
        where, args = build_where(**f)
        r = self._all(f"SELECT MIN(timestamp) AS first, MAX(timestamp) AS last FROM events{where}", args)[0]
        return r["first"], r["last"]

    # ---- alerts
    def insert_alert(self, a: dict):
        a = {**a, "event_ids": json.dumps(a.get("event_ids", [])), "severity_rank": SEVERITY_RANK[a["severity"]]}
        cols = ("id", "rule_id", "rule_name", "severity", "severity_rank", "risk", "group_key", "fingerprint", "status",
                "first_seen", "last_seen", "count", "event_ids", "summary", "notified")
        a.setdefault("status", "open"); a.setdefault("count", 1); a.setdefault("notified", 0)
        self._run(f"INSERT INTO alerts ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", [a[c] for c in cols])

    def find_open_alert(self, fingerprint: str, since: str):
        rows = self._all("SELECT * FROM alerts WHERE fingerprint=? AND status IN ('open','acknowledged') AND last_seen >= ? ORDER BY last_seen DESC LIMIT 1",
                         (fingerprint, since))
        return self._alert_row(rows[0]) if rows else None

    def update_alert(self, alert_id: str, **fields):
        allowed = {"status", "severity", "risk", "last_seen", "count", "event_ids", "summary", "notified"}
        sets, args = [], []
        for k, v in fields.items():
            if k not in allowed:
                raise ValueError(k)
            if k == "event_ids": v = json.dumps(v)
            if k == "severity": sets.append("severity_rank=?"); args.append(SEVERITY_RANK[v])
            sets.append(f"{k}=?"); args.append(v)
        self._run(f"UPDATE alerts SET {','.join(sets)} WHERE id=?", (*args, alert_id))

    @staticmethod
    def _alert_row(d):
        d["event_ids"] = json.loads(d.get("event_ids") or "[]"); d.pop("severity_rank", None); return d

    def list_alerts(self, status=None, min_severity=None, match=None, limit=100, offset=0) -> list[dict]:
        w, a = [], []
        if status: w.append("status = ?"); a.append(status)
        if min_severity: w.append("severity_rank >= ?"); a.append(SEVERITY_RANK[min_severity])
        if match: w.append("group_key LIKE ?"); a.append(f"%{match}%")
        rows = self._all("SELECT * FROM alerts" + (" WHERE " + " AND ".join(w) if w else "") +
                         " ORDER BY severity_rank DESC, last_seen DESC LIMIT ? OFFSET ?", (*a, limit, offset))
        return [self._alert_row(r) for r in rows]

    def get_alert(self, alert_id: str):
        rows = self._all("SELECT * FROM alerts WHERE id=?", (alert_id,))
        return self._alert_row(rows[0]) if rows else None

    def alert_summary(self) -> dict:
        rows = self._all("SELECT severity, COUNT(*) AS n FROM alerts WHERE status IN ('open','acknowledged') GROUP BY severity")
        return {r["severity"]: r["n"] for r in rows}

    # ---- users / settings / tuning
    def get_user(self, username):
        r = self._all("SELECT * FROM users WHERE username=?", (username,)); return r[0] if r else None

    def upsert_user(self, username, password_hash, role):
        self._run("INSERT INTO users(username,password_hash,role) VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, role=excluded.role",
                  (username, password_hash, role))

    def list_users(self):
        return self._all("SELECT username, role FROM users ORDER BY username")

    def get_setting(self, key):
        r = self._all("SELECT value FROM settings WHERE key=?", (key,)); return r[0]["value"] if r else None

    def set_setting(self, key, value):
        self._run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def get_tuning(self) -> dict:
        return {r["rule_id"]: {"enabled": bool(r["enabled"]), "sensitivity": r["sensitivity"]}
                for r in self._all("SELECT * FROM rule_tuning")}

    def set_tuning(self, rule_id, enabled=True, sensitivity=1.0):
        self._run("INSERT INTO rule_tuning(rule_id,enabled,sensitivity) VALUES(?,?,?) ON CONFLICT(rule_id) DO UPDATE SET enabled=excluded.enabled, sensitivity=excluded.sensitivity",
                  (rule_id, int(enabled), sensitivity))
