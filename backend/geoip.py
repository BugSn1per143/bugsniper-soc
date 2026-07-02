"""
geoip.py
--------
Enrich attacker IP addresses with:
  - Geolocation (country, city, lat/lon, ISP/org) via the free ip-api.com service
  - A best-effort remote OS guess from the ICMP TTL (128≈Windows, 64≈Linux/Unix,
    255≈network device). Labelled "estimated" because it is a heuristic.

Lookups run in background threads and are cached, so the live snapshot never
blocks on the network. Private/local IPs are skipped.
"""

from __future__ import annotations

import json
import re
import subprocess
import threading
import time
import urllib.request

_cache: dict[str, dict] = {}
_inflight: set[str] = set()
_lock = threading.Lock()

TTL_RE = re.compile(r"TTL=(\d+)", re.IGNORECASE)


def _is_private(ip: str) -> bool:
    if not ip:
        return True
    if ip in ("0.0.0.0", "::", "127.0.0.1", "::1"):
        return True
    return (
        ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("169.254.")
        or any(ip.startswith(f"172.{i}.") for i in range(16, 32))
        or ip.startswith(("fe80", "fc", "fd"))
    )


def _os_from_ttl(ip: str) -> str:
    """Single ICMP echo; infer OS family from the returned TTL."""
    try:
        p = subprocess.run(["ping", "-n", "1", "-w", "1200", ip],
                           capture_output=True, text=True, timeout=5)
        m = TTL_RE.search(p.stdout)
        if not m:
            return "Unknown (no reply)"
        ttl = int(m.group(1))
        if ttl >= 200:
            return f"Network device (TTL {ttl})"
        if ttl > 64:
            return f"Windows (TTL {ttl})"
        if ttl > 32:
            return f"Linux/Unix/Android (TTL {ttl})"
        return f"Unknown (TTL {ttl})"
    except Exception:
        return "Unknown"


def _geo_lookup(ip: str) -> dict:
    url = (f"http://ip-api.com/json/{ip}"
           "?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,query")
    try:
        with urllib.request.urlopen(url, timeout=6) as r:
            data = json.loads(r.read().decode())
        if data.get("status") != "success":
            return {"status": "fail", "message": data.get("message", "lookup failed")}
        return {
            "status": "ok",
            "country": data.get("country", ""),
            "country_code": data.get("countryCode", ""),
            "region": data.get("regionName", ""),
            "city": data.get("city", ""),
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "isp": data.get("isp", ""),
            "org": data.get("org", ""),
            "asn": data.get("as", ""),
        }
    except Exception as e:  # noqa: BLE001
        return {"status": "error", "message": str(e)}


def _worker(ip: str):
    geo = _geo_lookup(ip)
    os_guess = _os_from_ttl(ip)
    with _lock:
        _cache[ip] = {**geo, "os_guess": os_guess, "ts": time.time(), "resolved": True}
        _inflight.discard(ip)


def enrich(ip: str) -> dict:
    """Return cached enrichment for an IP, kicking off a background lookup if
    we haven't seen it yet. Never blocks."""
    if _is_private(ip):
        return {"status": "private", "resolved": True, "os_guess": "",
                "country": "Private/LAN", "city": "", "lat": None, "lon": None}
    with _lock:
        if ip in _cache:
            return _cache[ip]
        if ip not in _inflight:
            _inflight.add(ip)
            threading.Thread(target=_worker, args=(ip,), daemon=True).start()
        return {"status": "resolving", "resolved": False, "os_guess": "…",
                "country": "resolving…", "city": "", "lat": None, "lon": None}
