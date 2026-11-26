"""Ingestion pipeline: thread-safe submit() -> queue -> batch parse -> store -> correlate -> alert."""
from __future__ import annotations
import asyncio
import logging
import socket

from .ingest import tail
from .parsers import parse_line

log = logging.getLogger("siem.pipeline")


class Pipeline:
    def __init__(self, store, engine, alerts, batch_size=200, flush_interval=0.5, queue_size=100_000):
        self.store, self.engine, self.alerts = store, engine, alerts
        self.batch_size, self.flush_interval, self.queue_size = batch_size, flush_interval, queue_size
        self.stats = {"received": 0, "stored": 0, "unparsed": 0, "dropped": 0, "alerts": 0}
        self.loop = self.queue = self.task = None

    async def start(self):
        self.loop = asyncio.get_running_loop()
        self.queue = asyncio.Queue(self.queue_size)
        self.task = asyncio.create_task(self._run())

    async def stop(self):
        if self.queue: await self.queue.join()
        if self.task: self.task.cancel()

    def submit(self, line: str, host: str | None = None):
        """Safe to call from any thread."""
        self.loop.call_soon_threadsafe(self._put, (line, host))

    def _put(self, item):
        try:
            self.queue.put_nowait(item); self.stats["received"] += 1
        except asyncio.QueueFull:
            self.stats["dropped"] += 1       # shed load rather than block receivers

    def wait_idle(self, timeout=30):
        """Block (from a worker thread) until everything submitted so far is processed."""
        asyncio.run_coroutine_threadsafe(self.queue.join(), self.loop).result(timeout)

    async def _run(self):
        batch = []
        while True:
            try:
                batch.append(await asyncio.wait_for(self.queue.get(), self.flush_interval))
            except asyncio.TimeoutError:
                continue
            while len(batch) < self.batch_size and not self.queue.empty():
                batch.append(self.queue.get_nowait())
            try:
                await self.loop.run_in_executor(None, self._process, batch)
            except Exception:
                log.exception("batch failed")
            for _ in batch: self.queue.task_done()
            batch = []

    def _process(self, batch):
        events = []
        for line, host in batch:
            ev = parse_line(line, host)
            if ev: events.append(ev)
            else: self.stats["unparsed"] += 1
        if not events:
            return
        self.store.insert_many(events); self.stats["stored"] += len(events)
        matches = self.engine.process(events, self.store.get_tuning())
        if matches:
            self.stats["alerts"] += len(self.alerts.handle(matches))


def tail_into_pipeline(path: str, pipeline: Pipeline):
    """Run in a daemon thread: follow a file and feed new lines to the pipeline."""
    host = socket.gethostname()
    for line in tail(path, follow=True):
        if line: pipeline.submit(line, host)
