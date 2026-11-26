import asyncio, os, shutil, socket, tempfile, time
import pytest
from fastapi.testclient import TestClient
from siem.server import create_app
from siem.config import load_config
from siem.receiver import drain, start_syslog, stop_syslog
from tools.generate_logs import generate

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture()
def client(monkeypatch):
    d = tempfile.mkdtemp(); shutil.copy(os.path.join(ROOT, "rules.yaml"), d)
    monkeypatch.setenv("SIEM_ADMIN_PASSWORD", "correct-horse-battery")
    app = create_app(os.path.join(d, "t.db"), os.path.join(d, "rules.yaml"), load_config())
    with TestClient(app) as c:
        yield c


def auth(c, user="admin", pw="correct-horse-battery"):
    r = c.post("/api/auth/login", json={"username": user, "password": pw}); assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def load(c, h):
    r = c.post("/api/ingest", json={"lines": generate(), "host": "t"}, headers=h); assert r.status_code == 200
    return r.json()


def test_auth_required_and_throttle(client):
    assert client.get("/api/events").status_code == 401
    assert client.get("/api/events", headers={"Authorization": "Bearer junk"}).status_code == 401
    for _ in range(5): assert client.post("/api/auth/login", json={"username": "admin", "password": "x"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"}).status_code == 429


def test_roles(client):
    h = auth(client)
    assert client.post("/api/users", json={"username": "ana", "password": "analyst-pass-1", "role": "analyst"}, headers=h).status_code == 201
    a = auth(client, "ana", "analyst-pass-1")
    assert client.get("/api/events", headers=a).status_code == 200
    assert client.post("/api/ingest", json={"lines": ["x"]}, headers=a).status_code == 403
    assert client.post("/api/rules", json={}, headers=a).status_code == 403
    assert client.put("/api/rules/port-scan/tuning", json={"sensitivity": 1.5}, headers=a).status_code == 200  # analysts may tune


def test_ingest_search_stats_pivot_export(client):
    h = auth(client); load(client, h)
    ev = client.get("/api/events?range=all&q=type:failed_login user:root&limit=5", headers=h).json()
    assert ev["total"] > 0 and all(e["user"] == "root" for e in ev["events"])
    s = client.get("/api/stats/summary?range=all", headers=h).json()
    assert s["total"] == 294 and s["top_sources"]["198.51.100.7"] == 40
    tl = client.get("/api/stats/timeline?range=all", headers=h).json()
    assert sum(p["count"] for p in tl["series"]) == 294
    hm = client.get("/api/stats/heatmap?range=all&x=source_ip&y=dest_ip", headers=h).json()
    assert "10.0.0.5" in hm["y"]
    assert client.get("/api/stats/heatmap?x=message&y=user", headers=h).status_code == 422
    geo = client.get("/api/stats/geo?range=all", headers=h).json(); assert {g["ip"] for g in geo} == {"203.0.113.50", "198.51.100.7"}
    pv = client.get("/api/pivot/ip/203.0.113.50?range=all", headers=h).json()
    assert pv["total"] == 13 and pv["by_type"]["failed_login"] == 12 and pv["alerts"]
    assert client.get("/api/pivot/user/admin?range=all", headers=h).json()["related_ips"].get("203.0.113.50")
    csv = client.get("/api/events/export?range=all&format=csv&ip=198.51.100.7", headers=h)
    assert csv.text.count("\n") == 41 and "attachment" in csv.headers["content-disposition"]
    js = client.get("/api/events/export?range=all&format=json&q=sev>=high", headers=h).json(); assert isinstance(js, list)
    one = client.get(f"/api/events/{ev['events'][0]['id']}", headers=h); assert one.status_code == 200 and "raw" in one.json()
    assert client.get("/api/stats/escalating?range=1h", headers=h).json()[0]["ip"] == "198.51.100.7"


def test_csv_formula_injection_neutralised(client):
    h = auth(client)
    client.post("/api/ingest", json={"lines": ["Nov 19 10:00:00 h1 app[1]: =HYPERLINK(\"http://evil\")"]}, headers=h)
    assert "'=HYPERLINK" in client.get("/api/events/export?range=all", headers=h).text.replace('""', '"')


def test_alerts_and_rules_lifecycle(client):
    h = auth(client); load(client, h)
    al = client.get("/api/alerts", headers=h).json()
    ids = {a["rule_id"]: a for a in al}
    assert {"ssh-bruteforce-then-success", "port-scan", "sudo-sensitive-file", "failed-login-burst"} <= set(ids)
    assert al[0]["severity"] == "critical"      # sorted by severity
    assert ids["port-scan"]["count"] == 2        # repeated trigger grouped, not duplicated
    d = client.get(f"/api/alerts/{ids['port-scan']['id']}", headers=h).json(); assert len(d["events"]) >= 15
    assert client.patch(f"/api/alerts/{ids['port-scan']['id']}", json={"status": "acknowledged"}, headers=h).json()["status"] == "acknowledged"
    assert client.patch(f"/api/alerts/{ids['port-scan']['id']}", json={"status": "bogus"}, headers=h).status_code == 422
    # create / validate / update / delete a rule, live-reloaded
    new = {"id": "root-fail", "name": "Root failures", "severity": "medium", "window": "5m", "group_by": "source_ip",
           "steps": [{"match": {"event_type": "failed_login", "user": "root"}, "count": 2}]}
    assert client.post("/api/rules", json=new, headers=h).status_code == 201
    assert client.post("/api/rules", json=new, headers=h).status_code == 409
    assert client.post("/api/rules", json={**new, "id": "bad", "window": "soon"}, headers=h).status_code == 422
    load(client, h)
    assert any(a["rule_id"] == "root-fail" for a in client.get("/api/alerts", headers=h).json())
    assert client.put("/api/rules/root-fail", json={**new, "severity": "high"}, headers=h).status_code == 200
    assert client.delete("/api/rules/root-fail", headers=h).status_code == 200
    assert "root-fail" not in [r["id"] for r in client.get("/api/rules", headers=h).json()]


def test_drain_framing():
    got = []
    rest = drain(b"<13>one\n<13>two\n5 hello11 world part", got.append)
    assert got == ["<13>one", "<13>two", "hello"] and rest == b"11 world part"
    assert drain(rest + b"ial", got.append) == b"" or got[-1].startswith("world")


def test_live_syslog_udp_tcp(monkeypatch):
    d = tempfile.mkdtemp(); shutil.copy(os.path.join(ROOT, "rules.yaml"), d)
    monkeypatch.setenv("SIEM_ADMIN_PASSWORD", "correct-horse-battery")
    def free():
        s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
    port = free()
    cfg = load_config(); cfg["syslog"] = {"host": "127.0.0.1", "udp_port": port, "tcp_port": port}
    app = create_app(os.path.join(d, "t.db"), os.path.join(d, "rules.yaml"), cfg, receivers=True)
    with TestClient(app) as c:
        h = auth(c)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t = socket.create_connection(("127.0.0.1", port))
        now = time.strftime("%b %e %H:%M:%S", time.gmtime())
        later = time.strftime("%b %e %H:%M:%S", time.gmtime(time.time() + 1))   # the success happens after the failures
        for i in range(6):   # brute force over UDP...
            u.sendto(f"<38>{now} bastion sshd[1]: Failed password for root from 203.0.113.99 port 22 ssh2".encode(), ("127.0.0.1", port))
        # ...then success over TCP, octet-counted
        m = f"<38>{later} bastion sshd[1]: Accepted password for root from 203.0.113.99 port 22 ssh2".encode()
        t.sendall(str(len(m)).encode() + b" " + m); t.close()
        for _ in range(50):
            time.sleep(0.1)
            if any(a["rule_id"] == "ssh-bruteforce-then-success" for a in c.get("/api/alerts", headers=h).json()): break
        al = c.get("/api/alerts", headers=h).json()
        assert any(a["rule_id"] == "ssh-bruteforce-then-success" and a["group_key"] == "source_ip=203.0.113.99" for a in al), al
        assert c.get("/api/health").json()["pipeline"]["stored"] == 7
