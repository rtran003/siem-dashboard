"""Detection rules: YAML format, validation, and step matching.

A rule is an ordered list of steps evaluated per group (e.g. per source IP) inside a time window:
  - match:   field conditions (equality, list-membership, `<field>__contains`, `external: true`, `min_severity`)
  - count:   how many matching events satisfy the step (default 1)
  - distinct: count distinct values of a field instead (e.g. distinct destination ports)
A single-step rule is a threshold rule; multiple steps form a sequence ("5 failures THEN a success")."""
from __future__ import annotations
import ipaddress
import re
from dataclasses import dataclass, field

import yaml

from .models import SEVERITY_RANK, Event

DEFAULT_INTERNAL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128")
INTERNAL_NETS = [ipaddress.ip_network(n) for n in DEFAULT_INTERNAL]
_BASE_RISK = {"informational": 10, "low": 25, "medium": 50, "high": 70, "critical": 90}
_EVENT_FIELDS = ("source_ip", "dest_ip", "user", "source_host", "event_type", "severity", "message", "parser")
_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


def set_internal_networks(cidrs):
    INTERNAL_NETS[:] = [ipaddress.ip_network(c, strict=False) for c in cidrs]


def is_external(ip) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return not any(addr in n for n in INTERNAL_NETS)


def field_value(ev: Event, name: str):
    if name in _EVENT_FIELDS:
        return getattr(ev, name)
    prefix = name + ":"
    for t in ev.tags:
        if t.startswith(prefix):
            return t[len(prefix):]
    return None


def parse_duration(v) -> int:
    if isinstance(v, (int, float)) and v > 0:
        return int(v)
    m = re.fullmatch(r"(\d+)\s*([smhd])", str(v).strip())
    if not m:
        raise ValueError(f"invalid window {v!r} (use e.g. 30s, 5m, 2h, 1d)")
    return int(m[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]


@dataclass
class Step:
    match: dict
    count: int = 1
    distinct: str | None = None


@dataclass
class Rule:
    id: str
    name: str
    severity: str
    window: int
    steps: list[Step]
    group_by: list[str] = field(default_factory=lambda: ["source_ip"])
    risk: int = 50
    description: str = ""
    enabled: bool = True


def rule_from_dict(d: dict) -> Rule:
    if not isinstance(d, dict):
        raise ValueError("rule must be a mapping")
    for k in ("id", "name", "severity", "window", "steps"):
        if k not in d:
            raise ValueError(f"missing field: {k}")
    if not _ID.match(str(d["id"])):
        raise ValueError("id must be lowercase letters, digits, '-' or '_'")
    if d["severity"] not in SEVERITY_RANK:
        raise ValueError(f"severity must be one of {list(SEVERITY_RANK)}")
    if not isinstance(d["steps"], list) or not d["steps"]:
        raise ValueError("steps must be a non-empty list")
    steps = []
    for i, s in enumerate(d["steps"], 1):
        if not isinstance(s, dict) or not isinstance(s.get("match"), dict) or not s["match"]:
            raise ValueError(f"step {i}: 'match' must be a non-empty mapping")
        count = int(s.get("count", 1))
        if count < 1:
            raise ValueError(f"step {i}: count must be >= 1")
        steps.append(Step(match=s["match"], count=count, distinct=s.get("distinct")))
    gb = d.get("group_by", "source_ip")
    gb = [gb] if isinstance(gb, str) else list(gb)
    risk = int(d.get("risk", _BASE_RISK[d["severity"]]))
    if not 0 <= risk <= 100:
        raise ValueError("risk must be 0-100")
    return Rule(id=str(d["id"]), name=str(d["name"]), severity=d["severity"], window=parse_duration(d["window"]),
                steps=steps, group_by=gb, risk=risk, description=str(d.get("description", "")),
                enabled=bool(d.get("enabled", True)))


def step_matches(step: Step, ev: Event) -> bool:
    for k, v in step.match.items():
        if k == "external":
            if bool(v) != is_external(ev.source_ip):
                return False
        elif k == "min_severity":
            if SEVERITY_RANK[ev.severity] < SEVERITY_RANK.get(v, 0):
                return False
        elif k.endswith("__contains"):
            if str(v).lower() not in str(field_value(ev, k[:-10]) or "").lower():
                return False
        else:
            val = field_value(ev, k)
            if (val not in v) if isinstance(v, list) else (val != v):
                return False
    return True


def read_raw(path: str) -> list[dict]:
    with open(path) as f:
        return (yaml.safe_load(f) or {}).get("rules", [])


def write_raw(path: str, raw: list[dict]):
    with open(path, "w") as f:
        yaml.safe_dump({"rules": raw}, f, sort_keys=False, default_flow_style=False)


def load_rules(path: str) -> list[Rule]:
    return [rule_from_dict(r) for r in read_raw(path)]
