"""FastAPI backend: auth, event search, stats, rules, alerts, pivots, export, and the web UI."""
from __future__ import annotations
import argparse
import asyncio
import csv
import io
import json
import logging
import os
import secrets
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

import jwt
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import analytics, geo, rules as rules_mod
from .alerts import AlertManager, build_notifiers
from .auth import LoginThrottle, decode_token, hash_password, make_token, verify_password
from .config import load_config
from .engine import Engine
from .models import SEVERITY_RANK, to_epoch, to_iso
from .pipeline import Pipeline, tail_into_pipeline
from .receiver import start_syslog, stop_syslog
from .storage import EventStore

log = logging.getLogger("siem")
WEB = Path(__file__).resolve().parent.parent / "web"
RANGES = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800, "30d": 2592000}
CSV_COLS = ["timestamp", "severity", "event_type", "source_host", "source_ip", "dest_ip", "user", "message", "tags", "id"]


class LoginIn(BaseModel): username: str; password: str
class UserIn(BaseModel): username: str = Field(min_length=2, max_length=64); password: str = Field(min_length=8); role: str = "analyst"
class IngestIn(BaseModel): lines: list[str] = Field(max_length=10000); host: str | None = None; wait: bool = True
class TuningIn(BaseModel): enabled: bool = True; sensitivity: float = Field(1.0, ge=0.25, le=4.0)
class StatusIn(BaseModel): status: str


def create_app(db_path="siem.db", rules_path="rules.yaml", config=None, receivers=False, tail_paths=(), demo=False) -> FastAPI:
    cfg = config or load_config()
    rules_mod.set_internal_networks(cfg["internal_networks"])
    store = EventStore(db_path)
    secret = os.environ.get("SIEM_SECRET") or store.get_setting("jwt_secret")
    if not secret:
        secret = secrets.token_hex(32); store.set_setting("jwt_secret", secret)
    engine = Engine(rules_mod.load_rules(rules_path))
    al = cfg["alerting"]
    alerts = AlertManager(store, build_notifiers(al), al["min_notify_severity"], al["cooldown_minutes"] * 60)
    pipeline = Pipeline(store, engine, alerts)
    throttle = LoginThrottle()

    if not store.list_users():     # bootstrap first admin
        pw = os.environ.get("SIEM_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        store.upsert_user("admin", hash_password(pw), "admin")
        print(f"\n*** Created user 'admin' with password: {pw}  (set SIEM_ADMIN_PASSWORD to choose your own) ***\n", flush=True)

    @asynccontextmanager
    async def lifespan(app):
        await pipeline.start()
        handles = {}
        if receivers:
            s = cfg["syslog"]
            handles = await start_syslog(pipeline.submit, s["host"], s["udp_port"], s["tcp_port"])
            print(f"syslog listening on {s['host']}:{s['udp_port']} (udp) / {s['tcp_port']} (tcp)", flush=True)
        for p in tail_paths:
            threading.Thread(target=tail_into_pipeline, args=(p, pipeline), daemon=True).start()
        if demo:
            from tools.generate_logs import generate
            for line in generate(): pipeline._put((line, "demo"))   # already on the loop thread
            await pipeline.queue.join()
            print(f"demo data loaded: {store.count()} events, {len(store.list_alerts())} alerts", flush=True)
        yield
        await stop_syslog(handles); await pipeline.stop()

    app = FastAPI(title="Mini SIEM", lifespan=lifespan)
    app.state.store, app.state.pipeline, app.state.engine, app.state.alerts = store, pipeline, engine, alerts
    bearer = HTTPBearer(auto_error=False)

    def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)):
        if not creds: raise HTTPException(401, "Not authenticated")
        try: p = decode_token(creds.credentials, secret)
        except jwt.PyJWTError: raise HTTPException(401, "Invalid or expired token")
        return {"username": p["sub"], "role": p["role"]}

    def admin_only(u=Depends(current_user)):
        if u["role"] != "admin": raise HTTPException(403, "Admin role required")
        return u

    def norm_time(v):
        try: return to_iso(to_epoch(v))
        except ValueError: raise HTTPException(422, f"invalid timestamp: {v}")

    def flt(range: str = "24h", start: str | None = None, end: str | None = None, q: str | None = None,
            source_ip: str | None = None, dest_ip: str | None = None, ip: str | None = None, user: str | None = None,
            event_type: str | None = None, min_severity: str | None = None, host: str | None = None) -> dict:
        if min_severity and min_severity not in SEVERITY_RANK: raise HTTPException(422, "invalid min_severity")
        if start or end:
            s, e = (norm_time(start) if start else None), (norm_time(end) if end else None)
        elif range in RANGES:
            s, e = to_iso(time.time() - RANGES[range]), None
        elif range == "all": s = e = None
        else: raise HTTPException(422, f"range must be one of {list(RANGES)} or 'all'")
        return {"start": s, "end": e, "q": q, "source_ip": source_ip, "dest_ip": dest_ip, "ip": ip, "user": user,
                "event_type": event_type, "min_severity": min_severity, "host": host}

    # ---------- auth / users
    @app.post("/api/auth/login")
    def login(body: LoginIn, request: Request):
        key = f"{body.username}|{request.client.host if request.client else '-'}"
        if throttle.blocked(key): raise HTTPException(429, "Too many failed attempts; try again later")
        u = store.get_user(body.username)
        if not u or not verify_password(body.password, u["password_hash"]):
            throttle.fail(key); raise HTTPException(401, "Invalid credentials")
        throttle.reset(key)
        return {"token": make_token(u["username"], u["role"], secret), "username": u["username"], "role": u["role"]}

    @app.get("/api/me")
    def me(u=Depends(current_user)): return u

    @app.get("/api/users")
    def users(u=Depends(admin_only)): return store.list_users()

    @app.post("/api/users", status_code=201)
    def add_user(b: UserIn, u=Depends(admin_only)):
        if b.role not in ("admin", "analyst"): raise HTTPException(422, "role must be admin or analyst")
        store.upsert_user(b.username, hash_password(b.password), b.role); return {"username": b.username, "role": b.role}

    @app.get("/api/health")
    def health(): return {"ok": True, "pipeline": pipeline.stats}

    # ---------- events
    @app.get("/api/events")
    def events(limit: int = Query(50, ge=1, le=1000), offset: int = Query(0, ge=0), f=Depends(flt), u=Depends(current_user)):
        return {"total": store.count(**f), "events": store.query(limit=limit, offset=offset, **f)}

    @app.get("/api/events/export")
    def export(format: str = "csv", limit: int = Query(100000, ge=1, le=500000), f=Depends(flt), u=Depends(current_user)):
        rows = store.query(limit=limit, **f)
        if format == "json":
            return Response(json.dumps(rows, indent=1), media_type="application/json",
                            headers={"Content-Disposition": "attachment; filename=events.json"})
        if format != "csv": raise HTTPException(422, "format must be csv or json")
        buf = io.StringIO(); w = csv.writer(buf); w.writerow(CSV_COLS)
        for r in rows:
            r = {**r, "tags": ";".join(r["tags"])}
            # neutralise spreadsheet formula injection in attacker-controlled fields
            w.writerow([("'" + str(r[c])) if isinstance(r[c], str) and r[c][:1] in "=+-@\t\r" else r[c] for c in CSV_COLS])
        return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=events.csv"})

    @app.get("/api/events/{event_id}")
    def event(event_id: str, u=Depends(current_user)):
        e = store.get_event(event_id)
        if not e: raise HTTPException(404, "Event not found")
        return e

    @app.post("/api/ingest")
    def ingest(b: IngestIn, u=Depends(admin_only)):
        for line in b.lines: pipeline.submit(line, b.host)
        if b.wait: pipeline.wait_idle()
        return {"accepted": len(b.lines), "pipeline": pipeline.stats}

    # ---------- stats
    @app.get("/api/stats/summary")
    def summary(f=Depends(flt), u=Depends(current_user)):
        return {"total": store.count(**f), "by_severity": store.count_by("severity", **f), "by_type": store.count_by("event_type", **f),
                "top_sources": store.count_by("source_ip", limit=10, skip_null=True, **f),
                "top_users": store.count_by("user", limit=10, skip_null=True, **f), "open_alerts": store.alert_summary()}

    @app.get("/api/stats/timeline")
    def tl(bucket: int | None = Query(None, ge=10), f=Depends(flt), u=Depends(current_user)):
        return analytics.timeline(store, f["start"], f["end"], bucket, **{k: v for k, v in f.items() if k not in ("start", "end")})

    @app.get("/api/stats/heatmap")
    def heatmap(x: str = "source_ip", y: str = "event_type", f=Depends(flt), u=Depends(current_user)):
        try: return store.cross_tab(x, y, **f)
        except ValueError: raise HTTPException(422, "unsupported dimension")

    @app.get("/api/stats/geo")
    def geomap(f=Depends(flt), u=Depends(current_user)):
        out = []
        for ip, n in store.count_by("source_ip", limit=200, skip_null=True, **f).items():
            g = geo.lookup(ip)
            if g: out.append({"ip": ip, "count": n, **g})
        return out

    @app.get("/api/stats/escalating")
    def escalating(f=Depends(flt), u=Depends(current_user)):
        now = to_epoch(f["end"]) if f["end"] else time.time()
        span = now - to_epoch(f["start"]) if f["start"] else 3600
        return analytics.escalating_sources(store, now, max(300, int(span / 2)))

    # ---------- investigation pivots
    @app.get("/api/pivot/{kind}/{value}")
    def pivot(kind: str, value: str, f=Depends(flt), u=Depends(current_user)):
        if kind not in ("ip", "user"): raise HTTPException(404, "kind must be ip or user")
        base = {**f, "ip": None, "user": None, "source_ip": None, "dest_ip": None, "q": None, kind: value}
        first, last = store.time_bounds(**base)
        return {"kind": kind, "value": value, "total": store.count(**base), "first_seen": first, "last_seen": last,
                "by_type": store.count_by("event_type", **base), "hosts": store.count_by("source_host", skip_null=True, **base),
                "related_users": store.count_by("user", limit=15, skip_null=True, **base) if kind == "ip" else {},
                "related_ips": store.count_by("source_ip", limit=15, skip_null=True, **base) if kind == "user" else {},
                "geo": geo.lookup(value) if kind == "ip" else None,
                "alerts": store.list_alerts(match=value, limit=50), "events": store.query(limit=100, **base)}

    # ---------- alerts
    @app.get("/api/alerts")
    def list_alerts(status: str | None = None, min_severity: str | None = None, limit: int = Query(100, le=500), offset: int = 0, u=Depends(current_user)):
        return store.list_alerts(status, min_severity, limit=limit, offset=offset)

    @app.get("/api/alerts/{alert_id}")
    def alert(alert_id: str, u=Depends(current_user)):
        a = store.get_alert(alert_id)
        if not a: raise HTTPException(404, "Alert not found")
        return {**a, "events": store.events_by_ids(a["event_ids"][:200])}

    @app.patch("/api/alerts/{alert_id}")
    def set_status(alert_id: str, b: StatusIn, u=Depends(current_user)):
        if b.status not in ("open", "acknowledged", "closed"): raise HTTPException(422, "invalid status")
        if not store.get_alert(alert_id): raise HTTPException(404, "Alert not found")
        store.update_alert(alert_id, status=b.status); return store.get_alert(alert_id)

    # ---------- rules (YAML-backed; admins edit, analysts tune)
    def reload_rules():
        engine.set_rules(rules_mod.load_rules(rules_path))

    @app.get("/api/rules")
    def get_rules(u=Depends(current_user)):
        tuning = store.get_tuning()
        return [{**r, "tuning": tuning.get(r["id"], {"enabled": True, "sensitivity": 1.0})} for r in rules_mod.read_raw(rules_path)]

    def _save(raw_rule, replace_id=None):
        try: rules_mod.rule_from_dict(raw_rule)
        except (ValueError, TypeError) as e: raise HTTPException(422, str(e))
        raw = rules_mod.read_raw(rules_path)
        ids = [r["id"] for r in raw]
        if replace_id is None and raw_rule["id"] in ids: raise HTTPException(409, "Rule id already exists")
        if replace_id is not None:
            if replace_id not in ids: raise HTTPException(404, "Rule not found")
            raw = [raw_rule if r["id"] == replace_id else r for r in raw]
        else: raw.append(raw_rule)
        rules_mod.write_raw(rules_path, raw); reload_rules(); return raw_rule

    @app.post("/api/rules", status_code=201)
    def create_rule(body: dict, u=Depends(admin_only)): return _save(body)

    @app.put("/api/rules/{rule_id}")
    def update_rule(rule_id: str, body: dict, u=Depends(admin_only)):
        if body.get("id") != rule_id: raise HTTPException(422, "id in body must match URL")
        return _save(body, rule_id)

    @app.delete("/api/rules/{rule_id}")
    def delete_rule(rule_id: str, u=Depends(admin_only)):
        raw = rules_mod.read_raw(rules_path)
        if rule_id not in [r["id"] for r in raw]: raise HTTPException(404, "Rule not found")
        rules_mod.write_raw(rules_path, [r for r in raw if r["id"] != rule_id]); reload_rules(); return {"deleted": rule_id}

    @app.put("/api/rules/{rule_id}/tuning")
    def tune(rule_id: str, b: TuningIn, u=Depends(current_user)):
        if rule_id not in [r["id"] for r in rules_mod.read_raw(rules_path)]: raise HTTPException(404, "Rule not found")
        store.set_tuning(rule_id, b.enabled, b.sensitivity); return b

    # ---------- UI
    app.mount("/static", StaticFiles(directory=WEB), name="static")

    @app.get("/", include_in_schema=False)
    def index(): return FileResponse(WEB / "index.html")

    return app


def main():
    ap = argparse.ArgumentParser(description="Mini SIEM server")
    ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--db", default="siem.db"); ap.add_argument("--rules", default="rules.yaml"); ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--syslog", action="store_true", help="start UDP/TCP syslog receivers")
    ap.add_argument("--tail", action="append", default=[], help="follow a log file (repeatable)")
    ap.add_argument("--demo", action="store_true", help="load generated sample attacks on startup")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(create_app(a.db, a.rules, load_config(a.config), a.syslog, a.tail, a.demo), host=a.host, port=a.port)


if __name__ == "__main__":
    main()
