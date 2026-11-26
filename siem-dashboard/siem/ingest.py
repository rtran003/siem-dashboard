"""File ingestion: parse a log file (optionally following it like `tail -f`, surviving rotation)."""
from __future__ import annotations
import argparse
import os
import socket
import time

from .parsers import parse_line
from .storage import EventStore


def tail(path: str, follow: bool = False, poll: float = 0.5):
    """Yield lines; in follow mode yield None when idle (so callers can flush batches)."""
    f = open(path, "r", errors="replace")
    try:
        while True:
            line = f.readline()
            if line:
                yield line.rstrip("\n")
                continue
            if not follow:
                return
            yield None
            time.sleep(poll)
            try:
                st = os.stat(path)
                if st.st_ino != os.fstat(f.fileno()).st_ino or st.st_size < f.tell():  # rotated/truncated
                    f.close(); f = open(path, "r", errors="replace")
            except FileNotFoundError:
                pass
    finally:
        f.close()


def ingest_file(path: str, store: EventStore, follow: bool = False, batch_size: int = 500) -> dict:
    host = socket.gethostname()
    batch, stats = [], {"lines": 0, "events": 0, "unparsed": 0}

    def flush():
        if batch:
            stats["events"] += store.insert_many(batch); batch.clear()

    for line in tail(path, follow):
        if line is None:
            flush(); continue
        stats["lines"] += 1
        ev = parse_line(line, default_host=host)
        if ev is None:
            if line.strip(): stats["unparsed"] += 1
            continue
        batch.append(ev)
        if len(batch) >= batch_size:
            flush()
    flush()
    return stats


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Ingest a log file into the SIEM database")
    ap.add_argument("path"); ap.add_argument("--db", default="siem.db"); ap.add_argument("--follow", action="store_true")
    a = ap.parse_args()
    print(ingest_file(a.path, EventStore(a.db), a.follow))
