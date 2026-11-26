"""IP geolocation. Uses a MaxMind GeoLite2-City database if GEOIP_DB is set and `geoip2` is installed;
otherwise only a tiny DEMO table (placeholder locations for the sample attacker IPs) is available."""
import os

from .rules import is_external

DEMO = {
    "203.0.113.50": {"country": "Demo region A", "lat": 52.5, "lon": 13.4},
    "198.51.100.7": {"country": "Demo region B", "lat": 35.7, "lon": 139.7},
}
_reader = None
if os.environ.get("GEOIP_DB"):
    try:
        import geoip2.database
        _reader = geoip2.database.Reader(os.environ["GEOIP_DB"])
    except Exception:
        _reader = None


def lookup(ip: str):
    if not is_external(ip):
        return None
    if _reader:
        try:
            r = _reader.city(ip)
            if r.location.latitude is not None:
                return {"country": r.country.name or "Unknown", "lat": r.location.latitude, "lon": r.location.longitude}
        except Exception:
            return None
    return DEMO.get(ip)
