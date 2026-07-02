"""
detector.py
-----------
Stateful attack detection. Where alerts.py does point-in-time system checks,
this module remembers behaviour across snapshots to catch real attacks:

  - Brute force      : repeated failed Windows logons grouped by source IP
  - Port scan        : one external IP touching many distinct local ports
  - Connection flood : many simultaneous connections from one external IP
  - Sensitive access : external IP reaching RDP/SMB/etc. listening services

It produces (a) attack alerts and (b) an "attackers" list -- each with the
source IP enriched with geolocation + OS guess + a blocked flag, which feeds
the dashboard's live world map and the block buttons.
"""

from __future__ import annotations

import threading
import time

from . import geoip, firewall, config, eventlog

SENSITIVE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS",
    445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
}

# Rolling per-IP state: ip -> {ports:set, failed:int, conns:int, reasons:set,
#                              first:ts, last:ts}
_state: dict[str, dict] = {}
_WINDOW = 600  # forget an attacker after 10 min of silence


def _touch(ip: str) -> dict:
    now = time.time()
    s = _state.get(ip)
    if not s:
        s = {"ports": set(), "failed": 0, "conns": 0, "reasons": set(),
             "first": now, "last": now}
        _state[ip] = s
    s["last"] = now
    return s


def _prune():
    now = time.time()
    for ip in [k for k, v in _state.items() if now - v["last"] > _WINDOW]:
        del _state[ip]


def _aid(*p):
    return "det-" + "-".join(str(x) for x in p)[:40].replace(" ", "_")


def analyze(connections: dict, listening: list, security: dict) -> dict:
    """Returns {'alerts': [...], 'attackers': [...]}."""
    cfg = config.load()["detection"]
    _prune()
    alerts = []

    listen_ports = {p["port"] for p in listening}

    # --- Inbound external connection behaviour -----------------------------
    # Only count connections that look INBOUND to one of our own services,
    # i.e. the *local* port is a listening port. Outbound connections (our
    # browser -> a CDN) use random high local ports and must NOT be treated as
    # attacks, otherwise normal browsing looks like a port scan.
    cycle_conn_by_ip: dict[str, int] = {}
    for c in connections.get("connections", []):
        if not c.get("external"):
            continue
        ip = c.get("remote_ip", "")
        if not ip:
            continue
        try:
            lport = int(c["local"].rsplit(":", 1)[-1])
        except (ValueError, IndexError):
            continue
        if lport not in listen_ports:
            continue  # outbound / ephemeral -> not an inbound attack signal
        s = _touch(ip)
        s["ports"].add(lport)
        cycle_conn_by_ip[ip] = cycle_conn_by_ip.get(ip, 0) + 1

    # Decay connection counts for IPs not seen inbound this cycle.
    for ip in _state:
        _state[ip]["conns"] = cycle_conn_by_ip.get(ip, 0)

    # --- Brute force from Windows Security log ------------------------------
    if security.get("available"):
        fails_by_ip: dict[str, int] = {}
        for e in security.get("events", []):
            if e.get("kind") == "fail" and e.get("ip"):
                fails_by_ip[e["ip"]] = fails_by_ip.get(e["ip"], 0) + 1
        for ip, n in fails_by_ip.items():
            s = _touch(ip)
            s["failed"] = n

    # --- Evaluate each tracked IP ------------------------------------------
    recon_ports = cfg.get("recon_ports", 2)
    auto_block_on = bool(cfg.get("auto_block"))
    auto_min = _rank(cfg.get("auto_block_severity", "high"))

    attackers = []
    for ip, s in _state.items():
        reasons = []
        category = "Recon"
        sev = "low"
        nports = len(s["ports"])

        if s["failed"] >= cfg["bruteforce_failed"]:
            reasons.append(f"Brute force — {s['failed']} failed logons")
            sev = "critical" if s["failed"] >= 10 else "high"
            category = "Attack"

        if nports >= cfg["portscan_ports"]:
            reasons.append(f"Service scan — probed {nports} of our services")
            sev = max(sev, "high", key=_rank)
            category = "Attack"
        elif nports >= recon_ports:
            # Low-level reconnaissance: even a light probe should register on the
            # gauge (a few points) and be recorded — it just isn't a full attack.
            reasons.append(f"Reconnaissance — probed {nports} of our services")
            sev = max(sev, ("medium" if nports >= 4 else "low"), key=_rank)

        if s["conns"] >= cfg["flood_conns"]:
            reasons.append(f"Connection flood — {s['conns']} inbound connections")
            sev = max(sev, "high", key=_rank)
            category = "Attack"

        hit_sensitive = s["ports"] & set(SENSITIVE_PORTS)
        if hit_sensitive:
            names = ", ".join(SENSITIVE_PORTS[p] for p in sorted(hit_sensitive))
            reasons.append(f"Inbound to sensitive service: {names}")
            sev = max(sev, "high", key=_rank)
            category = "Attack"

        if not reasons:
            continue

        s["reasons"] = set(reasons)
        geo = geoip.enrich(ip)
        is_blocked = ip in firewall.blocked_ips()

        # --- Automatic response --------------------------------------------
        # If enabled, the SOC blocks the attacker itself (admin + external only;
        # firewall.auto_block_ip is safe to call every poll). Runs off the
        # request path so the snapshot never waits on netsh.
        if auto_block_on and not is_blocked and _rank(sev) >= auto_min:
            threading.Thread(
                target=_auto_respond,
                args=(ip, sev, list(reasons), dict(geo), int(cfg.get("auto_block_minutes", 0))),
                daemon=True).start()

        loc = []
        if geo.get("city"):
            loc.append(geo["city"])
        if geo.get("country"):
            loc.append(geo["country"])
        location = ", ".join(loc) if loc else (geo.get("country") or "—")

        attackers.append({
            "ip": ip,
            "severity": sev,
            "category": category,
            "reasons": reasons,
            "ports": sorted(s["ports"])[:20],
            "failed": s["failed"],
            "conns": s["conns"],
            "first_seen": s["first"],
            "last_seen": s["last"],
            "blocked": is_blocked,
            "location": location,
            "country": geo.get("country", ""),
            "country_code": geo.get("country_code", ""),
            "city": geo.get("city", ""),
            "isp": geo.get("isp", ""),
            "org": geo.get("org", ""),
            "asn": geo.get("asn", ""),
            "lat": geo.get("lat"),
            "lon": geo.get("lon"),
            "os_guess": geo.get("os_guess", ""),
            "geo_status": geo.get("status", ""),
        })

        verb = "Attack" if category == "Attack" else "Recon"
        alerts.append({
            "id": _aid(ip, "attack"),
            "severity": sev,
            "category": category,
            "title": f"{verb} from {ip}" + (f" ({geo.get('country_code') or location})" if location != "—" else ""),
            "detail": "; ".join(reasons) + (" [BLOCKED]" if is_blocked else ""),
            "source": ip,
            "time": time.time(),
        })

        # Persist to the incident log (de-duped internally per IP).
        eventlog.record(category.lower(), ip, {
            "ip": ip, "severity": sev, "reasons": reasons,
            "location": location, "country": geo.get("country", ""),
            "country_code": geo.get("country_code", ""), "city": geo.get("city", ""),
            "isp": geo.get("isp", "") or geo.get("org", ""),
            "os_guess": geo.get("os_guess", ""),
            "ports": sorted(s["ports"])[:20], "failed": s["failed"],
            "blocked": is_blocked, "action": "auto-block" if (auto_block_on and _rank(sev) >= auto_min) else "monitored",
        })

    attackers.sort(key=lambda a: (_rank(a["severity"]), a["last_seen"]), reverse=True)
    return {"alerts": alerts, "attackers": attackers}


def _auto_respond(ip: str, sev: str, reasons: list, geo: dict, minutes: int = 0):
    """Block an attacker via the firewall and log the action. Runs in a
    background thread so the snapshot request never waits on netsh."""
    result = firewall.auto_block_ip(
        ip, note=f"auto-block: {reasons[0] if reasons else sev}", minutes=minutes)
    if not result:
        return
    eventlog.record("block", ip, {
        "ip": ip, "severity": sev, "reasons": reasons,
        "country": geo.get("country", ""), "country_code": geo.get("country_code", ""),
        "city": geo.get("city", ""), "isp": geo.get("isp", "") or geo.get("org", ""),
        "os_guess": geo.get("os_guess", ""),
        "blocked": result.get("ok", False),
        "action": "auto-block" if result.get("ok") else "auto-block-failed",
        "message": result.get("message") or result.get("error", ""),
    }, force=True)


_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
def _rank(sev: str) -> int:
    return _RANK.get(sev, 0)
