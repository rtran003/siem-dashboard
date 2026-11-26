"""Normalized event schema shared by every parser, the storage layer and (later) the API."""
from __future__ import annotations
import uuid
from dataclasses import dataclass, field, asdict

SEVERITIES = ["informational", "low", "medium", "high", "critical"]
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}


@dataclass
class Event:
    timestamp: str                      # ISO-8601, always UTC
    event_type: str                     # failed_login, successful_login, firewall_block, ...
    severity: str = "informational"
    message: str = ""
    source_host: str | None = None      # host that emitted the log
    source_ip: str | None = None        # remote/actor IP, when present
    dest_ip: str | None = None
    user: str | None = None
    raw: str = ""
    parser: str = ""
    tags: list = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def to_dict(self) -> dict:
        return asdict(self)


from datetime import datetime, timezone


def to_epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def to_iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")
