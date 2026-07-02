"""
main.py
-------
FastAPI application for the BugSniper SOC dashboard.

Endpoints
  GET  /api/snapshot        full live snapshot (system + attacks + attackers)
  GET  /api/health          liveness probe
  GET  /api/admin           is the server running elevated?
  GET  /api/notifications   toast feed (browser polls ?after=ts)
  GET  /api/settings        current config (password masked)
  POST /api/settings        update config
  POST /api/email/test      send a test email
  GET  /api/firewall/rules  active block rules (ledger)
  POST /api/firewall/block-ip      {ip, note}
  POST /api/firewall/block-port    {port, proto, note}
  POST /api/firewall/remove        {name}
  POST /api/process/kill           {pid}

Run:  python run.py   (or run.bat — right-click "Run as administrator" for
      full active-response powers: firewall blocks + Security-log logon events)
"""

from __future__ import annotations

import sys
import time
import threading
from collections import deque
from pathlib import Path

import psutil
from fastapi import FastAPI, Body
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import (collectors, alerts, detector, notifier, firewall, config,
               eventlog, posture, ransomware, behavior, diagnostics, triage)

app = FastAPI(title="BugSniper SOC", version="2.0")
# When frozen into a single .exe by PyInstaller, the bundled frontend lives in
# the temporary extraction dir (sys._MEIPASS); in source form it's ../frontend.
if getattr(sys, "frozen", False):
    FRONTEND_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "frontend"
else:
    FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

# ---------------------------------------------------------------------------
#  Rolling state
# ---------------------------------------------------------------------------
HISTORY_LEN = 60
_lock = threading.Lock()
_metric_history = deque(maxlen=HISTORY_LEN)
_alert_history: dict[str, dict] = {}
_alert_order = deque(maxlen=200)
_last_net = {"sent": 0, "recv": 0, "psent": 0, "precv": 0, "t": 0.0}
_host_info = collectors.get_host_info()


def _iso_to_epoch(iso: str) -> float:
    """Best-effort parse of an ISO-ish timestamp into epoch seconds (0 on fail).
    Used to make live Windows-event times sortable in the unified Event Explorer."""
    if not iso:
        return 0.0
    s = str(iso).strip().replace("Z", "").replace("T", " ")
    s = s.split(".")[0].split("+")[0].strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p"):
        try:
            return time.mktime(time.strptime(s, fmt))
        except (ValueError, OverflowError):
            continue
    return 0.0


def _fmt_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else ""


def _net_rates(net: dict) -> dict:
    now = time.time()
    sent, recv = net["bytes_sent"], net["bytes_recv"]
    psent, precv = net.get("packets_sent", 0), net.get("packets_recv", 0)
    if _last_net["t"] == 0:
        rate = {"up_kbps": 0.0, "down_kbps": 0.0, "pps_in": 0.0, "pps_out": 0.0}
    else:
        dt = max(now - _last_net["t"], 0.001)
        rate = {"up_kbps": round((sent - _last_net["sent"]) / dt / 1024, 1),
                "down_kbps": round((recv - _last_net["recv"]) / dt / 1024, 1),
                "pps_in": round((precv - _last_net["precv"]) / dt, 0),
                "pps_out": round((psent - _last_net["psent"]) / dt, 0)}
    _last_net.update(sent=sent, recv=recv, psent=psent, precv=precv, t=now)
    return rate


def _record_alerts(current: list):
    now = time.time()
    with _lock:
        for a in current:
            existing = _alert_history.get(a["id"])
            if existing:
                existing["count"] += 1
                existing["last_seen"] = now
                existing["severity"] = a["severity"]
                existing["detail"] = a["detail"]
            else:
                a = dict(a, count=1, first_seen=now, last_seen=now)
                _alert_history[a["id"]] = a
                _alert_order.appendleft(a["id"])


psutil.cpu_percent(interval=None, percpu=True)
psutil.cpu_percent(interval=None)


def _sampler():
    n = 0
    while True:
        try:
            m = collectors.get_system_metrics()
            rates = _net_rates(m["network"])
            with _lock:
                _metric_history.append({
                    "t": m["timestamp"], "cpu": m["cpu_percent"],
                    "mem": m["memory"]["percent"],
                    "up": rates["up_kbps"], "down": rates["down_kbps"],
                    "pps_in": rates["pps_in"], "pps_out": rates["pps_out"],
                })
            # Warm the (cached) PowerShell-backed reads off the request path so
            # the snapshot endpoint never blocks on them.
            if n % 6 == 0:
                collectors.get_security_events()
            if n % 30 == 0:
                collectors.get_system_health()
                collectors.get_defender_status()
        except Exception:
            pass
        n += 1
        time.sleep(2)


@app.on_event("startup")
def _startup():
    threading.Thread(target=_sampler, daemon=True, name="soc-sampler").start()
    firewall.start_reaper()    # lift expired temporary blocks (smart firewall)
    ransomware.start()         # 24/7 behavioural ransomware guard + auto-kill
    behavior.start()           # 24/7 fileless / LOLBin behaviour EDR
    diagnostics.start()        # 24/7 silent-killer health diagnostics


# ---------------------------------------------------------------------------
#  Core data
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return {"ok": True, "time": time.time()}


@app.get("/api/admin")
def admin():
    return {"is_admin": firewall.is_admin()}


@app.get("/api/snapshot")
def snapshot():
    metrics = collectors.get_system_metrics()
    connections = collectors.get_connections()
    processes = collectors.get_processes()
    listening = collectors.get_listening_ports()
    security = collectors.get_security_events()
    health = collectors.get_system_health()
    flow = collectors.get_flow_stats(connections, listening)
    defender = collectors.get_defender_status()
    fw_status = firewall.firewall_profiles()
    fw_status["watchdog"] = firewall.watchdog_status()
    is_admin = firewall.is_admin()

    rsom = ransomware.status()
    behv = behavior.status()
    diag = diagnostics.status()

    sys_alerts = alerts.analyze(metrics, connections, processes, listening, security)
    health_alerts = alerts.analyze_health(health)
    det = detector.analyze(connections, listening, security)
    all_alerts = (sys_alerts + health_alerts + det["alerts"]
                  + rsom["alerts"] + behv["alerts"] + diag["alerts"])

    _record_alerts(all_alerts)
    notifier.process(all_alerts)
    # Triage-weight the gauge: benign / false-positive findings contribute 0, so
    # the threat level stays near zero until a REAL attack is detected.
    triage.apply_verdicts(all_alerts)
    threat = alerts.threat_score(all_alerts)
    posture_report = posture.compute(defender, fw_status, listening, threat,
                                     is_admin, config.load()["detection"], security)
    intel = eventlog.intel()

    # Record host-instability events to the incident log too (de-duped).
    for ha in health_alerts:
        eventlog.record("system", ha["source"], {
            "severity": ha["severity"], "title": ha["title"],
            "detail": ha["detail"], "action": "logged",
        })

    with _lock:
        history = list(_metric_history)
        recent_alerts = [_alert_history[i] for i in list(_alert_order)[:40]
                         if i in _alert_history]
        last = _metric_history[-1] if _metric_history else {}
    active_ids = {a["id"] for a in all_alerts}
    for a in recent_alerts:
        a["active"] = a["id"] in active_ids

    # SIEM triage: attach an auto verdict (TP/FP/benign/review) + confidence +
    # any analyst disposition + the per-alert playbook, then roll up KPIs.
    triage.enrich(recent_alerts)
    triage_summary = triage.summary(recent_alerts)

    flow["pps_in"] = last.get("pps_in", 0)
    flow["pps_out"] = last.get("pps_out", 0)

    return JSONResponse({
        "host": _host_info,
        "metrics": metrics,
        "connections": connections,
        "processes": processes,
        "listening": listening,
        "security": security,
        "health": health,
        "flow": flow,
        "defender": defender,
        "firewall_status": fw_status,
        "posture": posture_report,
        "intel": intel,
        "ransomware": rsom,
        "behavior": behv,
        "diagnostics": diag,
        "alerts": all_alerts,
        "alert_history": recent_alerts,
        "triage": triage_summary,
        "attackers": det["attackers"],
        "threat": threat,
        "history": history,
        "is_admin": is_admin,
        "server_time": time.time(),
    })


@app.get("/api/notifications")
def notifications(after: float = 0.0):
    return {"items": notifier.feed(after), "time": time.time()}


@app.get("/api/threatlog")
def threatlog(limit: int = 100, kind: str = ""):
    """Persistent incident log — survives restarts. Who attacked, from where,
    on what, and what the SOC did about it."""
    return {"events": eventlog.recent(limit, kind), "stats": eventlog.stats()}


@app.get("/api/events")
def events(limit: int = 250, kind: str = "", q: str = ""):
    """Unified event/log explorer — one place to check *everything*: the
    persistent incident log (attacks / scans / blocks / system faults) merged
    with live Windows authentication events and host-stability events, all
    normalised to {time, time_str, kind, severity, source, message}. Supports a
    `kind` filter (attack/recon/block/auth/system) and a free-text `q` search."""
    merged: list[dict] = []

    # 1) Persistent incident log (already normalised, newest first).
    for e in eventlog.recent(400):
        msg = " · ".join(e.get("reasons", [])) if e.get("reasons") else (e.get("detail") or e.get("title") or "")
        merged.append({
            "time": e.get("time", 0),
            "time_str": e.get("time_str", ""),
            "kind": e.get("kind", "system"),
            "severity": e.get("severity", "info"),
            "source": e.get("ip") or e.get("key") or "—",
            "location": " ".join(x for x in (e.get("city", ""), e.get("country", "")) if x).strip(", "),
            "message": msg,
            "action": e.get("action", ""),
        })

    # 2) Live Windows authentication events (logon success/failure).
    sec = collectors.get_security_events()
    if sec.get("available"):
        for ev in sec.get("events", []):
            ts = ev.get("ts", 0) or _iso_to_epoch(ev.get("time", ""))
            merged.append({
                "time": ts,
                "time_str": _fmt_ts(ts) or (ev.get("time", "") or ""),
                "kind": "auth",
                "severity": "high" if ev.get("kind") == "fail" else "info",
                "source": ev.get("ip") or "local",
                "location": "",
                "message": f"{ev.get('label','Logon')} — user {ev.get('user','?')}",
                "action": "",
            })

    # 3) Host-stability / crash events.
    health = collectors.get_system_health()
    if health.get("available"):
        for ev in health.get("events", []):
            ts = ev.get("ts", 0) or _iso_to_epoch(ev.get("time", ""))
            merged.append({
                "time": ts,
                "time_str": _fmt_ts(ts) or (ev.get("time", "") or ""),
                "kind": "system",
                "severity": "high",
                "source": ev.get("source") or "system",
                "location": "",
                "message": f"#{ev.get('id','')} {ev.get('message','')}".strip(),
                "action": "",
            })

    if kind:
        merged = [e for e in merged if e.get("kind") == kind]
    if q:
        ql = q.lower()
        merged = [e for e in merged
                  if ql in (e.get("message", "") + " " + str(e.get("source", "")) + " " + e.get("location", "")).lower()]
    merged.sort(key=lambda e: e.get("time", 0), reverse=True)

    by_kind: dict[str, int] = {}
    for e in merged:
        by_kind[e["kind"]] = by_kind.get(e["kind"], 0) + 1
    return {"events": merged[:limit], "total": len(merged), "by_kind": by_kind}


@app.post("/api/triage")
def triage_set(body: dict = Body(...)):
    """Record (or clear) an analyst's verdict for an alert — true_positive /
    false_positive / benign / needs_review. The disposition persists and is
    re-applied to matching alerts on every poll (alert tuning)."""
    return triage.set_disposition(
        body.get("id", ""), body.get("verdict", ""),
        body.get("note", ""), body.get("title", ""))


# ---------------------------------------------------------------------------
#  Settings
# ---------------------------------------------------------------------------
@app.get("/api/settings")
def get_settings():
    return config.public()


@app.post("/api/settings")
def set_settings(patch: dict = Body(...)):
    # If password came back masked, don't overwrite the stored one.
    em = patch.get("email", {})
    if em.get("password") == "********":
        em.pop("password", None)
    config.save(patch)
    return {"ok": True, "settings": config.public()}


@app.post("/api/email/test")
def email_test():
    return notifier.send_test()


# ---------------------------------------------------------------------------
#  Active response
# ---------------------------------------------------------------------------
@app.get("/api/firewall/rules")
def fw_rules():
    return {"rules": firewall.list_rules(), "is_admin": firewall.is_admin()}


@app.post("/api/firewall/block-ip")
def fw_block_ip(body: dict = Body(...)):
    return firewall.block_ip(body.get("ip", ""), body.get("note", "manual block"))


@app.post("/api/firewall/block-port")
def fw_block_port(body: dict = Body(...)):
    return firewall.block_port(int(body.get("port", 0)),
                               body.get("proto", "TCP"),
                               body.get("note", "manual block"))


@app.post("/api/firewall/remove")
def fw_remove(body: dict = Body(...)):
    return firewall.remove_rule(body.get("name", ""))


@app.post("/api/firewall/enable")
def fw_enable():
    return firewall.enable_firewall_profiles()


@app.post("/api/process/kill")
def proc_kill(body: dict = Body(...)):
    return firewall.kill_process(int(body.get("pid", 0)))


# ---------------------------------------------------------------------------
#  Frontend
# ---------------------------------------------------------------------------
@app.get("/")
def index():
    return FileResponse(FRONTEND_DIR / "index.html")


app.mount("/", StaticFiles(directory=str(FRONTEND_DIR)), name="static")
