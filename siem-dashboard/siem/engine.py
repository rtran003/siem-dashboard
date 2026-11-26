"""Correlation engine: sliding-window sequence/threshold/distinct matching per group key, using event time."""
from __future__ import annotations
import threading
from collections import deque
from dataclasses import dataclass

from .models import Event, to_epoch
from .rules import Rule, field_value, step_matches


@dataclass
class Match:
    rule: Rule
    group_key: str
    first_ts: float
    last_ts: float
    event_ids: list
    risk: int
    summary: str


class Engine:
    MAX_PER_GROUP = 2000     # bounds memory/CPU under floods
    GC_EVERY = 2000

    def __init__(self, rules: list[Rule]):
        self._lock = threading.Lock()
        self.set_rules(rules)

    def set_rules(self, rules: list[Rule]):
        with self._lock:
            self.rules = list(rules); self._state = {}; self._seen = 0

    @staticmethod
    def _need(step, sens: float) -> int:
        return max(1, round(step.count / sens))   # higher sensitivity -> lower threshold

    def process(self, events: list[Event], tuning: dict | None = None) -> list[Match]:
        tuning, out = tuning or {}, []
        with self._lock:
            for ev in events:
                ts = to_epoch(ev.timestamp)
                self._seen += 1
                for rule in self.rules:
                    t = tuning.get(rule.id) or {}
                    if not rule.enabled or not t.get("enabled", True):
                        continue
                    idxs, vals = [], {}
                    for i, step in enumerate(rule.steps):
                        if step_matches(step, ev):
                            if step.distinct:
                                v = field_value(ev, step.distinct)
                                if v is None:
                                    continue
                                vals[i] = v
                            idxs.append(i)
                    if not idxs:
                        continue
                    gvals = [field_value(ev, g) for g in rule.group_by]
                    if any(v is None for v in gvals):
                        continue
                    key = "|".join(str(v) for v in gvals)
                    dq = self._state.setdefault((rule.id, key), deque(maxlen=self.MAX_PER_GROUP))
                    item = (ts, ev.id, idxs, vals)
                    if dq and ts < dq[-1][0]:      # late arrival (UDP vs TCP, multiple sources): keep time order
                        items = list(dq); items.append(item); items.sort(key=lambda x: x[0])   # stable: ties keep arrival order
                        dq.clear(); dq.extend(items)
                    else:
                        dq.append(item)
                    while dq and dq[-1][0] - dq[0][0] > rule.window:
                        dq.popleft()
                    m = self._evaluate(rule, key, dq, float(t.get("sensitivity", 1.0)))
                    if m:
                        out.append(m); dq.clear()
                if self._seen % self.GC_EVERY == 0:
                    self._gc(ts)
        return out

    def _evaluate(self, rule: Rule, key: str, dq, sens: float):
        step, n, seen, needed = 0, 0, set(), 0
        for ts, _id, idxs, vals in dq:
            if step in idxs:
                s = rule.steps[step]
                if s.distinct:
                    seen.add(vals[step]); n = len(seen)
                else:
                    n += 1
                need = self._need(s, sens)
                if n >= need:
                    needed += need; step += 1; n = 0; seen = set()
                    if step == len(rule.steps):
                        break
        if step < len(rule.steps):
            return None
        total = len(dq)
        risk = min(100, rule.risk + min(15, max(0, total - needed)))
        first, last = dq[0][0], dq[-1][0]
        label = ",".join(f"{g}={v}" for g, v in zip(rule.group_by, key.split("|")))
        return Match(rule, label, first, last, [e[1] for e in dq], risk,
                     f"{rule.name}: {label} ({total} events in {int(last - first)}s)")

    def _gc(self, now_ts: float):
        win = {r.id: r.window for r in self.rules}
        for k in [k for k, dq in self._state.items() if not dq or now_ts - dq[-1][0] > win.get(k[0], 0)]:
            del self._state[k]
