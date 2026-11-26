"""Trending and anomaly detection: bucketed volume vs rolling baseline, and escalating sources."""
from __future__ import annotations
import math
import time

from .models import to_epoch, to_iso

BUCKETS = (60, 300, 900, 3600, 21600, 86400)


def pick_bucket(span_s: float, target=60) -> int:
    return next((b for b in BUCKETS if span_s / b <= target), BUCKETS[-1])


def detect_anomalies(counts: list[int], lookback=24, z_thresh=3.0, min_count=5, min_history=6) -> list[dict]:
    """Flag buckets far above the rolling baseline. Flagged points are replaced by the baseline in the
    history so a sustained attack doesn't quietly become 'normal'. The noise floor is max(std, sqrt(mean))."""
    clean, out = [], []
    for x in counts:
        hist = clean[-lookback:]
        if len(hist) < min_history:
            out.append({"baseline": None, "z": None, "anomaly": False}); clean.append(x); continue
        mean = sum(hist) / len(hist)
        std = math.sqrt(sum((h - mean) ** 2 for h in hist) / len(hist))
        z = (x - mean) / max(std, math.sqrt(mean), 1.0)
        flag = z >= z_thresh and x >= min_count
        out.append({"baseline": round(mean, 2), "z": round(z, 2), "anomaly": flag})
        clean.append(mean if flag else x)
    return out


def timeline(store, start: str | None, end: str | None, bucket: int | None = None, **f) -> dict:
    end_ts = to_epoch(end) if end else time.time()
    if start:
        start_ts = to_epoch(start)
    else:
        first, _ = store.time_bounds(**f)
        start_ts = to_epoch(first) if first else end_ts - 3600
    bucket = bucket or pick_bucket(end_ts - start_ts)
    got = dict(store.timeline(bucket, start=start, end=end, **f))
    b0, b1 = int(start_ts // bucket * bucket), int(end_ts // bucket * bucket)
    ts = list(range(b0, b1 + bucket, bucket))
    counts = [got.get(t, 0) for t in ts]
    series = [{"t": t, "count": c, **a} for t, c, a in zip(ts, counts, detect_anomalies(counts))]
    return {"bucket": bucket, "series": series, "anomalies": sum(p["anomaly"] for p in series)}


SUSPICIOUS = ("failed_login", "invalid_user", "firewall_block")


def escalating_sources(store, now: float, window_s: int, ratio=2.0, min_recent=10) -> list[dict]:
    """Sources whose suspicious activity in the latest window is >= ratio x the previous window."""
    recent = store.count_by("source_ip", skip_null=True, event_types=SUSPICIOUS, start=to_iso(now - window_s), end=to_iso(now))
    prev = store.count_by("source_ip", skip_null=True, event_types=SUSPICIOUS, start=to_iso(now - 2 * window_s), end=to_iso(now - window_s - 1))
    out = [{"ip": ip, "recent": n, "previous": prev.get(ip, 0), "ratio": round(n / max(prev.get(ip, 0), 1), 1)}
           for ip, n in recent.items() if n >= min_recent and n >= ratio * max(prev.get(ip, 0), 1)]
    return sorted(out, key=lambda r: -r["recent"])
