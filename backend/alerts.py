"""
alerts.py
---------
A small heuristic detection engine. It takes the collected snapshot and turns
it into security/operational alerts with a severity, plus an overall threat
score (0-100) and threat level used by the dashboard's main gauge.

The rules are intentionally simple and transparent -- this is a learning SOC,
so every alert says exactly why it fired.
"""

from __future__ import annotations

import hashlib
import time

# Ports that are commonly abused or worth flagging when listening / connected.
SUSPICIOUS_PORTS = {
    23: "Telnet (cleartext)",
    21: "FTP (cleartext)",
    445: "SMB",
    3389: "RDP (remote desktop)",
    5900: "VNC",
    1433: "MSSQL",
    3306: "MySQL",
    4444: "Metasploit default",
    5555: "ADB / backdoor",
    6667: "IRC (botnet C2)",
    31337: "Elite / backdoor",
}

# Folders processes shouldn't usually run executables from.
SUSPICIOUS_PATHS = ("\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
                    "\\downloads\\", "\\public\\", "\\$recycle.bin\\")

SEVERITY_WEIGHT = {"critical": 45, "high": 16, "medium": 7, "low": 2, "info": 1}

# Ports dangerous enough that exposing them to the network is high severity on
# its own; the rest are medium (a posture issue, not an active attack).
HIGH_RISK_PORTS = {23, 3389, 4444, 5555, 6667, 31337, 5900}

# Only these categories move the THREAT gauge. The gauge answers "are we under
# attack right now?" — so it reflects active attacks, intrusions, recon and
# failed-auth bursts. Posture (open ports), capacity (CPU/disk/RAM) and host
# stability (crashes) are real and shown as alerts, but they don't by themselves
# mean someone is attacking, so they are kept OUT of the threat score. This is
# why a clean machine reads 0 and the number only climbs on real hostile
# activity.
THREAT_CATEGORIES = {"Attack", "Recon", "Intrusion", "Authentication"}


def _aid(*parts) -> str:
    """Stable id for an alert so the UI can de-dupe / track it."""
    return hashlib.md5("|".join(str(p) for p in parts).encode()).hexdigest()[:12]


def _alert(sev, category, title, detail, source=""):
    return {
        "id": _aid(category, title, source),
        "severity": sev,
        "category": category,
        "title": title,
        "detail": detail,
        "source": source,
        "time": time.time(),
    }


def analyze(metrics: dict, connections: dict, processes: list,
            listening: list, security: dict) -> list:
    """Return a list of alert dicts for the current snapshot."""
    alerts = []

    # --- Resource exhaustion ------------------------------------------------
    cpu = metrics.get("cpu_percent", 0)
    if cpu >= 92:
        alerts.append(_alert("high", "Performance", "CPU saturation",
                             f"CPU at {cpu:.0f}% -- possible runaway process or crypto-miner.",
                             "system"))
    elif cpu >= 80:
        alerts.append(_alert("medium", "Performance", "High CPU load",
                             f"CPU sustained at {cpu:.0f}%.", "system"))

    mem = metrics.get("memory", {}).get("percent", 0)
    if mem >= 92:
        alerts.append(_alert("high", "Performance", "Memory pressure",
                             f"RAM usage at {mem:.0f}% -- system may become unstable.", "system"))
    elif mem >= 85:
        alerts.append(_alert("medium", "Performance", "Elevated memory use",
                             f"RAM usage at {mem:.0f}%.", "system"))

    for d in metrics.get("disks", []):
        if d["percent"] >= 92:
            alerts.append(_alert("medium", "Storage", f"Disk almost full: {d['device']}",
                                 f"{d['device']} at {d['percent']:.0f}% ({d['used_gb']}/{d['total_gb']} GB).",
                                 "system"))

    # --- Exposed / risky listening ports -----------------------------------
    for p in listening:
        if p["port"] in SUSPICIOUS_PORTS:
            exposed = p["address"] in ("0.0.0.0", "::")
            if p["port"] in HIGH_RISK_PORTS:
                sev = "high" if exposed else "medium"
            else:
                sev = "medium" if exposed else "low"
            where = "all interfaces" if exposed else p["address"]
            alerts.append(_alert(
                sev, "Attack Surface",
                f"Risky service listening: {SUSPICIOUS_PORTS[p['port']]}",
                f"Port {p['port']}/{p['proto']} ({SUSPICIOUS_PORTS[p['port']]}) "
                f"open on {where} via {p['process'] or 'unknown'}.",
                f"port:{p['port']}"))

    # --- External connections ----------------------------------------------
    ext = connections.get("external", 0)
    if ext >= 40:
        alerts.append(_alert("high", "Network", "Many external connections",
                             f"{ext} active connections to public IPs -- check for beaconing/exfiltration.",
                             "network"))
    elif ext >= 20:
        alerts.append(_alert("medium", "Network", "Elevated external traffic",
                             f"{ext} active connections to public IPs.", "network"))

    # Connections to suspicious remote ports.
    for c in connections.get("connections", []):
        if not c.get("external") or c.get("status") != "ESTABLISHED":
            continue
        try:
            rport = int(c["remote"].rsplit(":", 1)[-1])
        except (ValueError, IndexError):
            continue
        if rport in SUSPICIOUS_PORTS:
            alerts.append(_alert(
                "high", "Intrusion", f"Outbound to risky port {rport}",
                f"{c['process'] or 'unknown'} -> {c['remote']} "
                f"({SUSPICIOUS_PORTS[rport]}).",
                f"conn:{c['remote']}"))

    # --- Suspicious process locations --------------------------------------
    for proc in processes:
        exe = (proc.get("exe") or "").lower()
        if exe and any(s in exe for s in SUSPICIOUS_PATHS):
            alerts.append(_alert(
                "medium", "Intrusion", f"Process from unusual path: {proc['name']}",
                f"PID {proc['pid']} ({proc['name']}) running from {proc['exe']}.",
                f"proc:{proc['pid']}"))

    # --- Authentication: brute-force / failed logons -----------------------
    if security.get("available"):
        failed = security.get("failed_logins", 0)
        if failed >= 10:
            alerts.append(_alert("critical", "Authentication", "Possible brute-force attack",
                                 f"{failed} failed logon attempts in recent Security log.",
                                 "auth"))
        elif failed >= 4:
            alerts.append(_alert("high", "Authentication", "Repeated failed logons",
                                 f"{failed} failed logon attempts detected.", "auth"))
        elif failed >= 1:
            alerts.append(_alert("low", "Authentication", "Failed logon",
                                 f"{failed} failed logon attempt(s) recorded.", "auth"))

    return alerts


# How much a triage verdict lets an alert move the gauge. The gauge answers
# "are we under a REAL attack right now?" — so a confirmed/likely true positive
# counts in full, an ambiguous one only nudges it, and anything triaged as
# benign or a false positive contributes NOTHING. This is what keeps the gauge
# near zero on a normal machine (e.g. a browser spawning a shell is real but
# benign, so it no longer inflates the number) and lets it climb only when an
# actual attack — malware, ransomware, a scan/brute-force — is detected.
VERDICT_FACTOR = {
    "true_positive": 1.0,
    "needs_review": 0.25,
    "benign": 0.0,
    "false_positive": 0.0,
}


def threat_score(alerts: list) -> dict:
    """Aggregate alerts into a 0-100 score + level for the main gauge.

    Only active-threat categories (see THREAT_CATEGORIES) contribute, and each
    contribution is scaled by its triage verdict (see VERDICT_FACTOR) — so the
    gauge reflects *triaged, real* threats, not raw alert noise. A clean machine
    reads 0; a benign-but-noisy finding adds nothing; a confirmed attack drives
    it high. `counts` = severity tally of the threats that moved the gauge (so
    the legend agrees with the score); `all_counts` = every finding incl.
    posture/capacity, for anyone who wants the honest total.
    """
    score = 0.0
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    # Severity tally of ONLY the alerts that actually move the gauge (active
    # threats that survived triage). This is what the dashboard legend under the
    # gauge shows, so the legend can never disagree with the score: on a clean
    # machine both read 0, and they climb together only on a real attack. The
    # full `counts` (every finding, incl. posture/capacity) stays available for
    # any consumer that wants the honest total.
    threat_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    threat_critical = 0
    for a in alerts:
        sev = a["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        if a.get("category") in THREAT_CATEGORIES:
            # Default to full weight when no triage verdict is attached, so the
            # gauge is never silently zeroed if triage is bypassed.
            factor = VERDICT_FACTOR.get(a.get("verdict", "true_positive"), 1.0)
            score += SEVERITY_WEIGHT.get(sev, 0) * factor
            if factor > 0:
                threat_counts[sev] = threat_counts.get(sev, 0) + 1
            # Only a real (full-weight) critical forces the CRITICAL level — a
            # benign/false-positive critical must not light up the gauge.
            if sev == "critical" and factor >= 1.0:
                threat_critical += 1

    score = int(min(100, round(score)))

    # CRITICAL is reserved for an actual active attack (a critical-severity
    # threat) or an overwhelming score -- not for posture/capacity noise.
    if threat_critical or score >= 85:
        level = "CRITICAL"
    elif score >= 55:
        level = "HIGH"
    elif score >= 28:
        level = "ELEVATED"
    elif score >= 10:
        level = "GUARDED"
    else:
        level = "SECURE"

    return {"score": score, "level": level,
            "counts": threat_counts, "all_counts": counts}


# Windows event IDs that indicate the machine itself is unhealthy (crashes /
# bugchecks / unexpected shutdowns / service failures) -> severity.
_HEALTH_SEVERITY = {
    1001: ("critical", "Bugcheck / BSOD"),       # Windows Error Reporting bugcheck
    41:   ("critical", "Unexpected reboot (kernel-power)"),
    6008: ("high", "Dirty / unexpected shutdown"),
    1000: ("high", "Application crash"),
    1002: ("medium", "Application hang"),
    7031: ("medium", "Service crashed unexpectedly"),
    7034: ("medium", "Service terminated unexpectedly"),
}


# Only raise a feed alert / notification for stability faults that happened
# recently — the System Health panel shows the full history, but the alert feed
# should react to *fresh* crashes, not replay days-old ones every poll.
_HEALTH_ALERT_WINDOW = 3600  # 1 hour


def analyze_health(health: dict) -> list:
    """Turn *recent* host-stability events (app crashes, BSODs, service
    failures) into alerts. Category 'System Stability' -> shown + can notify,
    but kept out of the threat score (a crash is a reliability problem, not an
    attack)."""
    out = []
    if not health or not health.get("available"):
        return out
    now = time.time()
    for ev in health.get("events", []):
        ts = ev.get("ts", 0)
        if ts and (now - ts) > _HEALTH_ALERT_WINDOW:
            continue
        eid = ev.get("id")
        sev, label = _HEALTH_SEVERITY.get(eid, ("low", f"Event {eid}"))
        src = ev.get("source") or ""
        out.append(_alert(
            sev, "System Stability", f"{label}",
            f"{ev.get('message') or label}"
            + (f" — {src}" if src else "")
            + (f" ({ev.get('time','')})" if ev.get("time") else ""),
            f"health:{eid}:{src}"))
    return out
