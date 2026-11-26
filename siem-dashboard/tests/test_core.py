import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT); sys.path.insert(0, ROOT)
import os, tempfile, time, json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from siem.storage import EventStore
from siem.parsers import parse_line
from siem.rules import load_rules, rule_from_dict
from siem.engine import Engine
from siem.alerts import AlertManager, WebhookNotifier
from siem.analytics import detect_anomalies, timeline, escalating_sources
from tools.generate_logs import generate

d = tempfile.mkdtemp()
store = EventStore(os.path.join(d, "t.db"))
events = [parse_line(l, "h") for l in generate()]
store.insert_many(events)

# query language
assert store.count(q="type:failed_login") == store.count(event_type="failed_login")
assert store.count(q="ip:198.51.100.7 dport:22") <= 1
assert store.count(q="-type:generic -type:firewall_block") > 0
assert store.count(q='"/etc/shadow"') == 1
assert store.count(q="sev>=high") == store.count(min_severity="high")
assert store.count(q="user:ali*") == store.count(user="alice")
print("query language ok")

# engine on stage-1 sample data (events are in time order)
rules = load_rules("rules.yaml")
eng = Engine(rules)
matches = eng.process(sorted(events, key=lambda e: e.timestamp))
by_rule = {}
for m in matches: by_rule.setdefault(m.rule.id, []).append(m)
print({k: len(v) for k, v in by_rule.items()})
assert "ssh-bruteforce-then-success" in by_rule and by_rule["ssh-bruteforce-then-success"][0].group_key == "source_ip=203.0.113.50"
assert "port-scan" in by_rule and "sudo-sensitive-file" in by_rule and "failed-login-burst" in by_rule
assert "external-root-login" not in by_rule and "password-spray" not in by_rule

# sensitivity: 3 users spraying; raising sensitivity lowers threshold (5 -> 2) so spray fires
sp = Engine(rules).process(sorted(events, key=lambda e: e.timestamp), {"password-spray": {"enabled": True, "sensitivity": 2.0}})
assert any(m.rule.id == "password-spray" for m in sp)
off = Engine(rules).process(sorted(events, key=lambda e: e.timestamp), {"port-scan": {"enabled": False}})
assert not any(m.rule.id == "port-scan" for m in off)
print("engine + tuning ok")

# alert grouping: port-scan fires twice but yields ONE alert (count=2)
got = []
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))); self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
am = AlertManager(store, [WebhookNotifier(f"http://127.0.0.1:{srv.server_port}/")], "high", 1800, async_notify=False)
alerts = am.handle(matches)
al = store.list_alerts()
ps = [a for a in al if a["rule_id"] == "port-scan"]
assert len(ps) == 1 and ps[0]["count"] == 2, ps
assert len(got) == len(al) and all(g["alert"]["severity"] in ("high", "critical") for g in got), (len(got), len(al))
print("alerts grouped:", [(a["rule_id"], a["severity"], a["risk"], a["count"]) for a in al])

# rule validation
for bad in ({"id": "X", "name": "n", "severity": "high", "window": "5m", "steps": [{"match": {"a": 1}}]},
            {"id": "ok-rule", "name": "n", "severity": "nope", "window": "5m", "steps": [{"match": {"a": 1}}]},
            {"id": "ok-rule", "name": "n", "severity": "high", "window": "5x", "steps": [{"match": {"a": 1}}]},
            {"id": "ok-rule", "name": "n", "severity": "high", "window": "5m", "steps": []}):
    try: rule_from_dict(bad); raise SystemExit("validation failed to reject")
    except ValueError: pass
print("validation ok")

# anomalies: steady ~10/bucket with noise, then spike
import random; random.seed(1)
c = [10 + random.randint(-3, 3) for _ in range(30)] + [60] + [10] * 3
a = detect_anomalies(c); flagged = [i for i, x in enumerate(a) if x["anomaly"]]
assert flagged == [30], flagged
tl = timeline(store, None, None); assert tl["bucket"] and sum(p["count"] for p in tl["series"]) == store.count()
esc = escalating_sources(store, time.time(), 1800)
print("anomaly ok; escalating (30m windows):", esc)


# out-of-order arrival: the success is delivered BEFORE the last failures but carries a later timestamp
from datetime import datetime, timedelta, timezone
from siem.models import Event
base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
def mk(i, etype): return Event(timestamp=(base + timedelta(seconds=i)).isoformat(), event_type=etype, source_ip="203.0.113.77", user="root", severity="low", id=f"ooo{i}{etype}")
fails = [mk(i, "failed_login") for i in range(6)]; ok = mk(10, "successful_login")
eng2 = Engine(load_rules("rules.yaml"))
got = eng2.process(fails[:3] + [ok] + fails[3:])
assert any(m.rule.id == "ssh-bruteforce-then-success" for m in got), [m.rule.id for m in got]
print("out-of-order correlation ok")
