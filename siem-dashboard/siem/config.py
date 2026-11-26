import os
import re
import yaml

DEFAULTS = {
    "internal_networks": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128"],
    "syslog": {"host": "0.0.0.0", "udp_port": 5514, "tcp_port": 5514},
    "alerting": {"min_notify_severity": "high", "cooldown_minutes": 30,
                 "webhook": {"url": ""}, "slack": {"webhook_url": ""},
                 "email": {"smtp_host": "", "smtp_port": 587, "starttls": True, "username": "", "password": "", "from": "siem@localhost", "to": []}},
}


def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def _expand(v):   # allow "${ENV_VAR}" in strings so secrets stay out of the file
    if isinstance(v, str):
        out = os.path.expandvars(v)
        return "" if re.search(r"\$\{\w+\}", out) else out   # unset variable -> empty (feature stays disabled)
    if isinstance(v, dict): return {k: _expand(x) for k, x in v.items()}
    if isinstance(v, list): return [_expand(x) for x in v]
    return v


def load_config(path: str | None = None) -> dict:
    over = {}
    if path and os.path.exists(path):
        with open(path) as f:
            over = yaml.safe_load(f) or {}
    return _expand(_merge(DEFAULTS, over))
