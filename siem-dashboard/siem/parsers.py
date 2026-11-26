"""Pluggable log parsers. Each parser has can_parse(line) and parse(line, default_host).
Add a new format by subclassing Parser and appending it to PARSERS (order = priority)."""
from __future__ import annotations
import json
import re
from datetime import datetime, timezone, timedelta

from .models import Event, SEVERITIES

# ---------- message classification (turns free text into event_type/user/ip) ----------
_IP = r"[0-9a-fA-F:.]+"
_RULES = [
    (re.compile(rf"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>{_IP})"), "failed_login", "low"),
    (re.compile(rf"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>{_IP})"), "successful_login", "informational"),
    (re.compile(rf"Invalid user (?P<user>\S+) from (?P<ip>{_IP})"), "invalid_user", "low"),
    (re.compile(r"(?P<user>\S+)\s+:\s+.*COMMAND=(?P<cmd>.*)"), "sudo_command", "medium"),
]
_KV = re.compile(r"(\w+)=(\S+)")


def classify_message(msg: str) -> dict:
    for rx, etype, sev in _RULES:
        m = rx.search(msg)
        if m:
            g = m.groupdict()
            return {"event_type": etype, "severity": sev, "user": g.get("user"), "source_ip": g.get("ip")}
    kv = dict(_KV.findall(msg))
    if "action" in kv and "src" in kv:  # firewall-style key=value line
        blocked = kv["action"].upper() in ("DROP", "DENY", "REJECT")
        tags = [f"dport:{kv['dport']}"] if "dport" in kv else []
        return {"event_type": "firewall_block" if blocked else "firewall_allow",
                "severity": "low" if blocked else "informational",
                "source_ip": kv["src"], "dest_ip": kv.get("dst"), "tags": tags}
    return {"event_type": "generic", "severity": "informational"}


def _utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


class Parser:
    name = "base"
    def can_parse(self, line: str) -> bool: raise NotImplementedError
    def parse(self, line: str, default_host: str | None = None) -> Event | None: raise NotImplementedError


class JSONParser(Parser):
    """Application logs: one JSON object per line. Recognized keys are mapped to the schema."""
    name = "json"
    def can_parse(self, line): return line.lstrip().startswith("{")

    def parse(self, line, default_host=None):
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            return None
        msg = str(d.get("message") or d.get("msg") or "")
        ts = d.get("timestamp") or d.get("time") or d.get("@timestamp")
        try:
            ts = _utc_iso(datetime.fromisoformat(str(ts).replace("Z", "+00:00")))
        except (ValueError, TypeError):
            ts = _utc_iso(datetime.now(timezone.utc))
        sev = str(d.get("severity") or d.get("level") or "informational").lower()
        sev = {"warning": "medium", "warn": "medium", "error": "high", "info": "informational", "debug": "informational"}.get(sev, sev)
        cls = classify_message(msg)
        return Event(timestamp=ts, event_type=d.get("event_type") or cls["event_type"],
                     severity=sev if sev in SEVERITIES else cls["severity"], message=msg,
                     source_host=d.get("host") or default_host,
                     source_ip=d.get("source_ip") or d.get("ip") or cls.get("source_ip"),
                     dest_ip=d.get("dest_ip"), user=d.get("user") or cls.get("user"),
                     raw=line, parser=self.name, tags=cls.get("tags", []))


class SyslogParser(Parser):
    """RFC 3164 (BSD) and RFC 5424 syslog, then classifies the message body."""
    name = "syslog"
    _R3164 = re.compile(r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d\d:\d\d:\d\d)\s(?P<host>\S+)\s(?P<prog>[^\s:\[]+)(?:\[\d+\])?:\s?(?P<msg>.*)$")
    _R5424 = re.compile(r"^<(?P<pri>\d{1,3})>1\s(?P<ts>\S+)\s(?P<host>\S+)\s(?P<prog>\S+)\s\S+\s\S+\s(?:-|\[.*?\])\s?(?P<msg>.*)$")

    def can_parse(self, line): return bool(self._R5424.match(line) or self._R3164.match(line))

    def parse(self, line, default_host=None):
        m = self._R5424.match(line)
        if m:
            try:
                ts = _utc_iso(datetime.fromisoformat(m["ts"].replace("Z", "+00:00")))
            except ValueError:
                ts = _utc_iso(datetime.now(timezone.utc))
        else:
            m = self._R3164.match(line)
            if not m:
                return None
            now = datetime.now(timezone.utc)
            dt = datetime.strptime(f"{now.year} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            if dt > now + timedelta(days=1):   # RFC 3164 has no year; handle Dec->Jan rollover
                dt = dt.replace(year=now.year - 1)
            ts = _utc_iso(dt)
        cls = classify_message(m["msg"])
        tags = cls.get("tags", []) + [f"prog:{m['prog']}"]
        return Event(timestamp=ts, event_type=cls["event_type"], severity=cls["severity"], message=m["msg"],
                     source_host=m["host"] or default_host, source_ip=cls.get("source_ip"),
                     dest_ip=cls.get("dest_ip"), user=cls.get("user"), raw=line, parser=self.name, tags=tags)


class GenericParser(Parser):
    """Fallback so no line is silently dropped."""
    name = "generic"
    def can_parse(self, line): return True
    def parse(self, line, default_host=None):
        cls = classify_message(line)
        return Event(timestamp=_utc_iso(datetime.now(timezone.utc)), event_type=cls["event_type"],
                     severity=cls["severity"], message=line, source_host=default_host,
                     source_ip=cls.get("source_ip"), dest_ip=cls.get("dest_ip"), user=cls.get("user"),
                     raw=line, parser=self.name, tags=cls.get("tags", []))


PARSERS: list[Parser] = [JSONParser(), SyslogParser(), GenericParser()]


def parse_line(line: str, default_host: str | None = None) -> Event | None:
    line = line.strip()
    if not line:
        return None
    for p in PARSERS:
        if p.can_parse(line):
            ev = p.parse(line, default_host)
            if ev:
                return ev
    return None
