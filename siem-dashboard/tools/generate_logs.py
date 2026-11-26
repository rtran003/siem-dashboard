"""Generate realistic sample logs with embedded attack scenarios for testing detection rules.
Scenarios: SSH brute force followed by a successful login, a firewall port scan, noisy baseline traffic."""
import argparse
import json
import random
from datetime import datetime, timedelta, timezone

USERS = ["alice", "bob", "carol", "dave"]
INTERNAL = ["10.0.0.%d" % i for i in range(10, 40)]
HOSTS = ["web01", "db01", "bastion01"]


def sys_line(ts, host, prog, msg, pid=None):
    p = f"{prog}[{pid or random.randint(1000, 30000)}]"
    return ts, f"{ts:%b %e %H:%M:%S} {host} {p}: {msg}"


def generate(hours=2, seed=42):
    random.seed(seed)
    now = datetime.now(timezone.utc)
    t0 = now - timedelta(hours=hours)
    out = []
    # Baseline: normal logins, occasional typo, sudo use, allowed traffic, app JSON logs
    for _ in range(hours * 120):
        ts = t0 + timedelta(seconds=random.randint(0, hours * 3600))
        u, ip, h = random.choice(USERS), random.choice(INTERNAL), random.choice(HOSTS)
        r = random.random()
        if r < 0.55:
            out.append(sys_line(ts, h, "sshd", f"Accepted publickey for {u} from {ip} port {random.randint(20000, 60000)} ssh2"))
        elif r < 0.65:
            out.append(sys_line(ts, h, "sshd", f"Failed password for {u} from {ip} port {random.randint(20000, 60000)} ssh2"))
        elif r < 0.75:
            out.append(sys_line(ts, h, "sudo", f"{u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; COMMAND=/usr/bin/apt update"))
        elif r < 0.9:
            out.append(sys_line(ts, "fw01", "kernel", f"action=ALLOW src={ip} dst=93.184.216.34 proto=TCP dport=443", 0))
        else:
            j = {"timestamp": ts.isoformat(), "host": "app01", "level": random.choice(["info", "warning", "error"]),
                 "user": u, "source_ip": ip, "message": random.choice(["request ok", "slow query", "upstream timeout"])}
            out.append((ts, json.dumps(j)))
    # Scenario 1: SSH brute force from 203.0.113.50 (12 failures) then success as admin
    bf = now - timedelta(minutes=40)
    for i in range(12):
        ts = bf + timedelta(seconds=i * 12)
        out.append(sys_line(ts, "bastion01", "sshd", f"Failed password for {random.choice(['root', 'admin', 'ubuntu'])} from 203.0.113.50 port {40000 + i} ssh2"))
    out.append(sys_line(bf + timedelta(seconds=160), "bastion01", "sshd", "Accepted password for admin from 203.0.113.50 port 40100 ssh2"))
    out.append(sys_line(bf + timedelta(seconds=190), "bastion01", "sudo", "admin : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/bin/cat /etc/shadow"))
    # Scenario 2: port scan from 198.51.100.7 (firewall drops across many ports)
    ps = now - timedelta(minutes=15)
    for i, port in enumerate(random.sample(range(20, 1024), 40)):
        out.append(sys_line(ps + timedelta(seconds=i * 0.7), "fw01", "kernel", f"action=DROP src=198.51.100.7 dst=10.0.0.5 proto=TCP dport={port}", 0))
    out.sort(key=lambda x: x[0])
    return [line for _, line in out]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=int, default=2); ap.add_argument("--out", default="sample.log")
    a = ap.parse_args()
    lines = generate(a.hours)
    open(a.out, "w").write("\n".join(lines) + "\n")
    print(f"wrote {len(lines)} lines to {a.out}")
