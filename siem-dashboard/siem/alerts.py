"""Alert lifecycle: grouping/dedup (fatigue prevention), severity threshold, and notifiers."""
from __future__ import annotations
import json
import logging
import smtplib
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage

from .engine import Match
from .models import SEVERITY_RANK, to_iso

log = logging.getLogger("siem.alerts")
MAX_EVIDENCE = 500


class Notifier:
    name = "base"
    def send(self, alert: dict): raise NotImplementedError


def _post_json(url: str, payload: dict):
    req = urllib.request.Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        r.read()


class WebhookNotifier(Notifier):
    name = "webhook"
    def __init__(self, url): self.url = url
    def send(self, alert): _post_json(self.url, {"type": "siem_alert", "alert": alert})


class SlackNotifier(Notifier):
    name = "slack"
    def __init__(self, url): self.url = url
    def send(self, a):
        _post_json(self.url, {"text": f":rotating_light: *[{a['severity'].upper()}]* {a['rule_name']}\n"
                                      f"{a['group_key']} | risk {a['risk']} | {a['count']} trigger(s)\n{a['summary']}"})


class EmailNotifier(Notifier):
    name = "email"
    def __init__(self, cfg): self.cfg = cfg
    def send(self, a):
        c = self.cfg
        msg = EmailMessage()
        msg["Subject"] = f"[SIEM {a['severity'].upper()}] {a['rule_name']} ({a['group_key']})"
        msg["From"], msg["To"] = c["from"], ", ".join(c["to"])
        msg.set_content(f"{a['summary']}\n\nRisk: {a['risk']}\nFirst seen: {a['first_seen']}\nLast seen: {a['last_seen']}\nAlert ID: {a['id']}\n")
        with smtplib.SMTP(c["smtp_host"], int(c.get("smtp_port", 587)), timeout=10) as s:
            if c.get("starttls", True): s.starttls()
            if c.get("username"): s.login(c["username"], c.get("password", ""))
            s.send_message(msg)


def build_notifiers(cfg: dict) -> list[Notifier]:
    out = []
    if (cfg.get("webhook") or {}).get("url"): out.append(WebhookNotifier(cfg["webhook"]["url"]))
    if (cfg.get("slack") or {}).get("webhook_url"): out.append(SlackNotifier(cfg["slack"]["webhook_url"]))
    e = cfg.get("email") or {}
    if e.get("smtp_host") and e.get("to"): out.append(EmailNotifier(e))
    return out


class AlertManager:
    def __init__(self, store, notifiers=None, min_notify="high", cooldown_s=1800, async_notify=True):
        self.store, self.notifiers = store, notifiers or []
        self.min_rank, self.cooldown = SEVERITY_RANK[min_notify], cooldown_s
        self.pool = ThreadPoolExecutor(max_workers=2) if async_notify else None
        self.sent = 0

    def handle(self, matches: list[Match]) -> list[dict]:
        out = []
        for m in matches:
            fp = f"{m.rule.id}|{m.group_key}"
            existing = self.store.find_open_alert(fp, to_iso(m.last_ts - self.cooldown))
            if existing:   # group into the existing alert instead of raising a new one
                ids = list(dict.fromkeys(existing["event_ids"] + m.event_ids))[-MAX_EVIDENCE:]
                self.store.update_alert(existing["id"], count=existing["count"] + 1, last_seen=max(existing["last_seen"], to_iso(m.last_ts)),
                                        risk=max(existing["risk"], m.risk), event_ids=ids, summary=m.summary)
                out.append(self.store.get_alert(existing["id"]))
                continue
            alert = {"id": uuid.uuid4().hex[:12], "rule_id": m.rule.id, "rule_name": m.rule.name, "severity": m.rule.severity,
                     "risk": m.risk, "group_key": m.group_key, "fingerprint": fp, "first_seen": to_iso(m.first_ts),
                     "last_seen": to_iso(m.last_ts), "event_ids": m.event_ids[-MAX_EVIDENCE:], "summary": m.summary}
            self.store.insert_alert(alert)
            out.append(self.store.get_alert(alert["id"]))
            if SEVERITY_RANK[alert["severity"]] >= self.min_rank and self.notifiers:
                self._notify(alert)
        return out

    def _notify(self, alert: dict):
        def run():
            ok = False
            for n in self.notifiers:
                try:
                    n.send(alert); ok = True
                except Exception as e:   # one failing channel must not block the others
                    log.warning("notifier %s failed: %s", n.name, e)
            if ok:
                self.store.update_alert(alert["id"], notified=1); self.sent += 1
        self.pool.submit(run) if self.pool else run()
