import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT); sys.path.insert(0, ROOT)
from siem.parsers import parse_line
from siem.storage import EventStore
from siem.ingest import ingest_file
import os, tempfile

# parser unit checks
e = parse_line("Nov 19 10:00:01 bastion01 sshd[123]: Failed password for invalid user root from 203.0.113.50 port 22 ssh2")
assert (e.event_type, e.user, e.source_ip, e.source_host) == ("failed_login", "root", "203.0.113.50", "bastion01"), e
e = parse_line("<34>1 2026-11-19T10:00:00Z web01 sshd 99 ID47 - Accepted publickey for alice from 10.0.0.9 port 1 ssh2")
assert e.event_type == "successful_login" and e.timestamp.startswith("2026-11-19T10:00:00"), e
e = parse_line("Nov 19 10:00:01 fw01 kernel: action=DROP src=198.51.100.7 dst=10.0.0.5 proto=TCP dport=22")
assert e.event_type == "firewall_block" and e.dest_ip == "10.0.0.5" and "dport:22" in e.tags, e
e = parse_line('{"timestamp":"2026-11-19T10:00:00Z","level":"error","user":"bob","message":"upstream timeout"}')
assert e.severity == "high" and e.user == "bob" and e.parser == "json", e
assert parse_line("   ") is None
print("parser checks passed")

# end-to-end: generate -> ingest -> query
from tools.generate_logs import generate
d = tempfile.mkdtemp(); log = os.path.join(d, "s.log")
open(log, "w").write("\n".join(generate()) + "\n")
store = EventStore(os.path.join(d, "t.db"))
print("ingest:", ingest_file(log, store))
print("by type:", store.count_by("event_type"))
print("top sources:", list(store.count_by("source_ip").items())[:3])
bf = store.query(source_ip="203.0.113.50", limit=500)
assert len(bf) == 12 + 2 + 0 or len(bf) >= 13, len(bf)
print("203.0.113.50 events:", len(bf), "| port-scan drops:", len(store.query(source_ip="198.51.100.7", event_type="firewall_block", limit=500)))
print("severity>=medium:", len(store.query(min_severity="medium", limit=1000)))
