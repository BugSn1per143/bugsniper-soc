"""
eventlog.py
-----------
Persistent incident / threat log for BugSniper SOC.

Every meaningful security event — a detected attacker, a port scan, an
auto-block / manual block, a brute-force burst — is appended as one JSON line to
./data/threat_log.jsonl so the record survives restarts (a real SOC keeps an
audit trail of who attacked, from where, and what the SOC did about it).

Writes are append-only and de-duplicated by a short cooldown per (kind, key) so
the same ongoing attack doesn't spam the log every poll. Nothing here raises on
failure — logging must never break the request path.
"""

from __future__ import annotations

import json
import threading
import time
from collections import deque

from .config import DATA_DIR

LOG_PATH = DATA_DIR / "threat_log.jsonl"
_lock = threading.Lock()

# In-memory mirror of the most recent entries so the API can serve them without
# re-reading the file every poll.
_recent: deque[dict] = deque(maxlen=500)
_seen: dict[str, float] = {}          # (kind|key) -> last logged ts
_DEDUPE = 300                          # don't relog the same event within 5 min
_loaded = False


def _load_once():
    global _loaded
    if _loaded:
        return
    _loaded = True
    if not LOG_PATH.exists():
        return
    try:
        lines = LOG_PATH.read_text("utf-8").splitlines()[-500:]
        for ln in lines:
            ln = ln.strip()
            if not ln:
                continue
            try:
                _recent.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
    except OSError:
        pass


def record(kind: str, key: str, data: dict, *, force: bool = False) -> bool:
    """Append an event. `kind` is a category (attack/recon/block/auth/system),
    `key` identifies the subject (usually an IP) for de-dupe. Returns True if it
    was actually written."""
    with _lock:
        _load_once()
        now = time.time()
        dk = f"{kind}|{key}"
        if not force and (now - _seen.get(dk, 0)) < _DEDUPE:
            return False
        _seen[dk] = now
        entry = dict(data, kind=kind, key=key, time=now,
                     time_str=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)))
        _recent.append(entry)
        try:
            with LOG_PATH.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return True


def recent(limit: int = 100, kind: str = "") -> list[dict]:
    with _lock:
        _load_once()
        items = list(_recent)
    if kind:
        items = [e for e in items if e.get("kind") == kind]
    items.reverse()  # newest first
    return items[:limit]


def stats() -> dict:
    with _lock:
        _load_once()
        items = list(_recent)
    counts: dict[str, int] = {}
    ips = set()
    for e in items:
        counts[e.get("kind", "?")] = counts.get(e.get("kind", "?"), 0) + 1
        if e.get("ip"):
            ips.add(e["ip"])
    return {"total": len(items), "by_kind": counts, "unique_ips": len(ips)}


# MITRE ATT&CK technique mapping — the lens enterprise SOCs report attacks
# through. We infer techniques from each incident's reasons/kind text.
_ATTACK_MAP = [
    ("brute force",        "T1110", "Brute Force"),
    ("failed logon",       "T1110", "Brute Force"),
    ("service scan",       "T1046", "Network Service Discovery"),
    ("reconnaissance",     "T1595", "Active Scanning"),
    ("probed",             "T1595", "Active Scanning"),
    ("connection flood",   "T1499", "Endpoint Denial of Service"),
    ("sensitive service",  "T1021", "Remote Services"),
    ("rdp",                "T1021.001", "Remote Desktop Protocol"),
    ("smb",                "T1021.002", "SMB/Windows Admin Shares"),
    ("risky port",         "T1571", "Non-Standard Port"),
    ("unusual path",       "T1036", "Masquerading"),
]


def _techniques_for(text: str) -> list[tuple]:
    t = text.lower()
    out = []
    for needle, tid, name in _ATTACK_MAP:
        if needle in t:
            out.append((tid, name))
    return out


def intel() -> dict:
    """A threat-intelligence rollup for the SOC dashboard: KPIs, the countries
    attacks come from, and the MITRE ATT&CK techniques observed."""
    with _lock:
        _load_once()
        items = list(_recent)

    now = time.time()
    blocked = unique_ips = last_24h = 0
    ip_set, country_counts, tech_counts = set(), {}, {}
    for e in items:
        kind = e.get("kind", "")
        if (now - e.get("time", 0)) <= 86400:
            last_24h += 1
        if kind in ("block",) or (e.get("action", "").startswith("auto-block") and e.get("blocked")):
            blocked += 1
        ip = e.get("ip")
        if ip:
            ip_set.add(ip)
        c = e.get("country")
        if c and kind in ("attack", "recon", "block"):
            cc = e.get("country_code", "")
            key = (c, cc)
            country_counts[key] = country_counts.get(key, 0) + 1
        blob = " ".join(e.get("reasons", []) or []) + " " + (e.get("detail", "") or "")
        for tid, name in _techniques_for(blob):
            tech_counts[(tid, name)] = tech_counts.get((tid, name), 0) + 1

    top_countries = [{"country": c, "code": cc, "count": n}
                     for (c, cc), n in sorted(country_counts.items(), key=lambda x: -x[1])[:6]]
    techniques = [{"id": tid, "name": name, "count": n}
                  for (tid, name), n in sorted(tech_counts.items(), key=lambda x: -x[1])[:8]]
    attacks = sum(1 for e in items if e.get("kind") in ("attack", "recon"))

    return {
        "total_incidents": len(items),
        "attacks": attacks,
        "blocked": blocked,
        "unique_ips": len(ip_set),
        "unique_countries": len(country_counts),
        "last_24h": last_24h,
        "top_countries": top_countries,
        "techniques": techniques,
    }
