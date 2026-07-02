"""
collectors.py
-------------
Real-world data collection from the local Windows machine.

Every function here returns plain dict / list structures (JSON-serialisable)
so the API layer can hand them straight to the dashboard. Nothing here raises
on failure -- if a data source is unavailable (e.g. the Security event log
needs Administrator rights) the collector degrades gracefully and reports it.
"""

from __future__ import annotations

import socket
import getpass
import platform
import subprocess
import json
import time
from datetime import datetime

import psutil


# ---------------------------------------------------------------------------
#  Host / environment
# ---------------------------------------------------------------------------
def get_host_info() -> dict:
    """Static-ish information about the machine being monitored."""
    addrs = []
    try:
        for name, snics in psutil.net_if_addrs().items():
            for snic in snics:
                if snic.family == socket.AF_INET and not snic.address.startswith("127."):
                    addrs.append({"iface": name, "ip": snic.address})
    except Exception:
        pass

    boot = psutil.boot_time()
    return {
        "hostname": socket.gethostname(),
        "user": getpass.getuser(),
        "os": f"{platform.system()} {platform.release()}",
        "os_version": platform.version(),
        "arch": platform.machine(),
        "cpu_cores_physical": psutil.cpu_count(logical=False),
        "cpu_cores_logical": psutil.cpu_count(logical=True),
        "ip_addresses": addrs,
        "boot_time": datetime.fromtimestamp(boot).isoformat(),
        "uptime_seconds": int(time.time() - boot),
    }


# ---------------------------------------------------------------------------
#  System vitals
# ---------------------------------------------------------------------------
def get_system_metrics() -> dict:
    """Live resource usage. cpu_percent uses the interval-less form so the
    call returns immediately (it compares against the previous sample)."""
    vmem = psutil.virtual_memory()
    swap = psutil.swap_memory()

    disks = []
    for part in psutil.disk_partitions(all=False):
        # Skip CD-ROM / empty removable drives that raise on query.
        if "cdrom" in part.opts or part.fstype == "":
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue
        disks.append({
            "device": part.device,
            "mount": part.mountpoint,
            "fstype": part.fstype,
            "total_gb": round(usage.total / 1e9, 1),
            "used_gb": round(usage.used / 1e9, 1),
            "percent": usage.percent,
        })

    net = psutil.net_io_counters()

    try:
        per_core = psutil.cpu_percent(interval=None, percpu=True)
    except Exception:
        per_core = []

    return {
        "cpu_percent": psutil.cpu_percent(interval=None),
        "cpu_per_core": per_core,
        "memory": {
            "percent": vmem.percent,
            "used_gb": round(vmem.used / 1e9, 1),
            "total_gb": round(vmem.total / 1e9, 1),
        },
        "swap": {
            "percent": swap.percent,
            "used_gb": round(swap.used / 1e9, 1),
            "total_gb": round(swap.total / 1e9, 1),
        },
        "disks": disks,
        "network": {
            "bytes_sent": net.bytes_sent,
            "bytes_recv": net.bytes_recv,
            "packets_sent": net.packets_sent,
            "packets_recv": net.packets_recv,
        },
        "timestamp": time.time(),
    }


# ---------------------------------------------------------------------------
#  Network connections
# ---------------------------------------------------------------------------
def _is_private(ip: str) -> bool:
    if not ip:
        return True
    if ip in ("0.0.0.0", "::", "127.0.0.1", "::1"):
        return True
    return (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or ip.startswith("169.254.")
        or any(ip.startswith(f"172.{i}.") for i in range(16, 32))
        or ip.startswith("fe80")
        or ip.startswith("fc")
        or ip.startswith("fd")
    )


# net_connections is the most expensive call; memoize briefly so a single
# snapshot (connections + listening ports) only enumerates sockets once.
_conn_cache = {"raw": None, "ts": 0.0, "denied": False}
_CONN_TTL = 1.5


# Resolving a PID -> process name is a syscall each time; cache it briefly so a
# snapshot with 100+ sockets doesn't pay it per connection.
_name_cache: dict[int, tuple] = {}
_NAME_TTL = 5.0


def _pname(pid):
    if not pid:
        return ""
    now = time.time()
    hit = _name_cache.get(pid)
    if hit and (now - hit[1]) < _NAME_TTL:
        return hit[0]
    try:
        name = psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        name = "?"
    _name_cache[pid] = (name, now)
    return name


def _inet_connections():
    now = time.time()
    if _conn_cache["raw"] is not None and (now - _conn_cache["ts"]) < _CONN_TTL:
        if _conn_cache["denied"]:
            raise psutil.AccessDenied
        return _conn_cache["raw"]
    try:
        raw = psutil.net_connections(kind="inet")
        _conn_cache.update(raw=raw, ts=now, denied=False)
        return raw
    except (psutil.AccessDenied, PermissionError):
        _conn_cache.update(raw=[], ts=now, denied=True)
        raise psutil.AccessDenied


def get_connections(limit: int = 200) -> dict:
    """Active network connections with the owning process resolved."""
    conns = []
    established = 0
    listening = 0
    external_count = 0

    try:
        raw = _inet_connections()
    except (psutil.AccessDenied, PermissionError):
        return {"connections": [], "established": 0, "listening": 0,
                "external": 0, "error": "Access denied (run as Administrator for full visibility)"}

    for c in raw:
        laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
        raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
        remote_ip = c.raddr.ip if c.raddr else ""
        pname = _pname(c.pid)

        if c.status == "ESTABLISHED":
            established += 1
        elif c.status == "LISTEN":
            listening += 1

        external = bool(remote_ip) and not _is_private(remote_ip)
        if external:
            external_count += 1

        conns.append({
            "proto": "TCP" if c.type == socket.SOCK_STREAM else "UDP",
            "local": laddr,
            "remote": raddr,
            "remote_ip": remote_ip,
            "status": c.status,
            "pid": c.pid,
            "process": pname,
            "external": external,
        })

    # External / established connections first -- they are the interesting ones.
    conns.sort(key=lambda x: (not x["external"], x["status"] != "ESTABLISHED"))

    return {
        "connections": conns[:limit],
        "total": len(conns),
        "established": established,
        "listening": listening,
        "external": external_count,
    }


def get_listening_ports() -> list:
    """Ports the machine is listening on -- the local attack surface."""
    ports = []
    seen = set()
    try:
        raw = _inet_connections()
    except (psutil.AccessDenied, PermissionError):
        return []

    for c in raw:
        if c.status != "LISTEN" or not c.laddr:
            continue
        key = (c.laddr.port, c.type)
        if key in seen:
            continue
        seen.add(key)
        pname = _pname(c.pid)
        ports.append({
            "port": c.laddr.port,
            "address": c.laddr.ip,
            "proto": "TCP" if c.type == socket.SOCK_STREAM else "UDP",
            "process": pname,
            "pid": c.pid,
        })
    ports.sort(key=lambda x: x["port"])
    return ports


# ---------------------------------------------------------------------------
#  Processes
# ---------------------------------------------------------------------------
def get_processes(top: int = 15) -> list:
    """Top processes by CPU, with memory and the path they run from."""
    procs = []
    for p in psutil.process_iter(["pid", "name", "username", "cpu_percent",
                                  "memory_percent", "exe", "create_time"]):
        try:
            info = p.info
            procs.append({
                "pid": info["pid"],
                "name": info["name"] or "?",
                "user": (info["username"] or "").split("\\")[-1],
                "cpu": round(info["cpu_percent"] or 0, 1),
                "mem": round(info["memory_percent"] or 0, 1),
                "exe": info["exe"] or "",
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    procs.sort(key=lambda x: (x["cpu"], x["mem"]), reverse=True)
    return procs[:top]


# ---------------------------------------------------------------------------
#  Windows authentication / security events
# ---------------------------------------------------------------------------
# Reading the Security event log requires Administrator rights. We shell out to
# PowerShell's Get-WinEvent and parse JSON. If it fails (non-admin) we report a
# friendly status instead of crashing.
_EVENT_PS = r"""
$ErrorActionPreference = 'Stop'
try {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4634,4647} -MaxEvents 60
    $out = foreach ($e in $events) {
        $p = $e.Properties
        [pscustomobject]@{
            Time = $e.TimeCreated.ToString('o')
            Id   = $e.Id
            User = if ($p.Count -gt 5) { $p[5].Value } else { '' }
            Ip   = ($p | ForEach-Object { $_.Value } | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1)
            Type = if ($e.Id -eq 4624 -or $e.Id -eq 4625) { if ($p.Count -gt 8) { $p[8].Value } else { '' } } else { '' }
        }
    }
    $out | ConvertTo-Json -Compress
} catch {
    Write-Output 'ACCESS_DENIED'
}
"""


# Reading the Security log shells out to PowerShell, which is relatively heavy.
# Cache the result so we don't spawn a process on every snapshot poll, and make
# sure only one reader runs at a time so the request path never blocks.
import threading as _threading
_sec_cache = {"data": None, "ts": 0.0}
_sec_lock = _threading.Lock()
_SEC_TTL = 15  # seconds


def get_security_events() -> dict:
    """Recent logon / failed-logon events from the Windows Security log.
    Cached; refreshed by at most one thread at a time. Never blocks callers
    other than the single refresher."""
    now = time.time()
    if _sec_cache["data"] is not None and (now - _sec_cache["ts"]) < _SEC_TTL:
        return _sec_cache["data"]

    if _sec_lock.acquire(blocking=False):
        try:
            result = _read_security_events()
            _sec_cache.update(data=result, ts=time.time())
            return result
        finally:
            _sec_lock.release()

    # Another thread is refreshing -> return last known (or a pending stub).
    return _sec_cache["data"] or {
        "events": [], "failed_logins": 0, "available": False,
        "note": "Reading Security log…",
    }


def _read_security_events() -> dict:
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _EVENT_PS],
            capture_output=True, text=True, timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {"events": [], "failed_logins": 0, "available": False,
                "note": "PowerShell unavailable or timed out"}

    raw = proc.stdout.strip()
    if not raw or "ACCESS_DENIED" in raw:
        return {"events": [], "failed_logins": 0, "available": False,
                "note": "Run the dashboard as Administrator to read the Security log"}

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"events": [], "failed_logins": 0, "available": False,
                "note": "Could not parse Security log"}

    if isinstance(data, dict):
        data = [data]

    id_map = {
        4624: ("Successful logon", "success"),
        4625: ("FAILED logon", "fail"),
        4634: ("Logoff", "info"),
        4647: ("User-initiated logoff", "info"),
    }

    events = []
    failed = 0
    for d in data:
        eid = d.get("Id")
        label, kind = id_map.get(eid, (f"Event {eid}", "info"))
        if kind == "fail":
            failed += 1
        events.append({
            "time": d.get("Time", ""),
            "id": eid,
            "label": label,
            "kind": kind,
            "user": d.get("User") or "",
            "ip": d.get("Ip") or "",
            "logon_type": d.get("Type") or "",
        })

    return {"events": events, "failed_logins": failed, "available": True}


# ---------------------------------------------------------------------------
#  System stability / internal health (crashes, BSODs, service failures)
# ---------------------------------------------------------------------------
# Watches the machine from the *inside*: not every threat comes over the wire —
# buggy drivers/apps crash the host. We read the Application + System event logs
# (no admin needed) for crash / bugcheck / unexpected-shutdown / service-failure
# events so the SOC can flag instability the way an enterprise endpoint agent
# would. Cached like the Security log so the request path never blocks.
_HEALTH_PS = r"""
$ErrorActionPreference = 'Stop'
try {
    $ev = @()
    try { $ev += Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,1001,6008,7031,7034; StartTime=(Get-Date).AddDays(-3)} -MaxEvents 30 -ErrorAction SilentlyContinue } catch {}
    try { $ev += Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000,1002; StartTime=(Get-Date).AddDays(-3)} -MaxEvents 30 -ErrorAction SilentlyContinue } catch {}
    $epoch = Get-Date '1970-01-01T00:00:00Z'
    $out = foreach ($e in $ev) {
        [pscustomobject]@{
            Time    = $e.TimeCreated.ToString('o')
            Ts      = [int64]($e.TimeCreated.ToUniversalTime() - $epoch).TotalSeconds
            Id      = $e.Id
            Source  = $e.ProviderName
            Message = (($e.Message -split "`r?`n") | Select-Object -First 1)
        }
    }
    @($out) | Sort-Object Time -Descending | Select-Object -First 40 | ConvertTo-Json -Compress
} catch {
    Write-Output 'HEALTH_ERR'
}
"""

_health_cache = {"data": None, "ts": 0.0}
_health_lock = _threading.Lock()
_HEALTH_TTL = 60  # seconds — stability events change slowly


def get_system_health() -> dict:
    """Recent host-stability events (app crashes, BSODs, unexpected shutdowns,
    service failures). Cached; at most one PowerShell reader at a time."""
    now = time.time()
    if _health_cache["data"] is not None and (now - _health_cache["ts"]) < _HEALTH_TTL:
        return _health_cache["data"]
    if _health_lock.acquire(blocking=False):
        try:
            result = _read_system_health()
            _health_cache.update(data=result, ts=time.time())
            return result
        finally:
            _health_lock.release()
    return _health_cache["data"] or {"events": [], "crashes": 0, "available": False,
                                      "note": "Reading event logs…"}


def _read_system_health() -> dict:
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _HEALTH_PS],
            capture_output=True, text=True, timeout=20,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {"events": [], "crashes": 0, "available": False,
                "note": "PowerShell unavailable or timed out"}

    raw = proc.stdout.strip()
    if "HEALTH_ERR" in raw:
        return {"events": [], "crashes": 0, "available": False,
                "note": "Could not read event logs"}
    if not raw or raw in ("null", "[]"):
        # Reader worked, simply no crash events -> a healthy machine.
        return {"events": [], "crashes": 0, "available": True}

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"events": [], "crashes": 0, "available": False,
                "note": "Could not parse event logs"}
    if isinstance(data, dict):
        data = [data]

    events = []
    for d in data:
        msg = (d.get("Message") or "").strip()
        if len(msg) > 160:
            msg = msg[:160] + "…"
        events.append({
            "time": d.get("Time", ""),
            "ts": d.get("Ts", 0),
            "id": d.get("Id"),
            "source": d.get("Source", ""),
            "message": msg,
        })
    return {"events": events, "crashes": len(events), "available": True}


# ---------------------------------------------------------------------------
#  Endpoint protection (Windows Defender / antivirus) status
# ---------------------------------------------------------------------------
_DEFENDER_PS = (
    "$ErrorActionPreference='Stop';"
    "try { $s = Get-MpComputerStatus;"
    "[pscustomobject]@{"
    " RealTime=$s.RealTimeProtectionEnabled; Antivirus=$s.AntivirusEnabled;"
    " Antispyware=$s.AntispywareEnabled; Service=$s.AMServiceEnabled;"
    " Nis=$s.NISEnabled; SigAge=$s.AntivirusSignatureAge;"
    " Tamper=$s.IsTamperProtected;"
    " QuickAge=$s.QuickScanAge; FullAge=$s.FullScanAge"
    " } | ConvertTo-Json -Compress }"
    " catch { Write-Output 'DEF_NA' }"
)

_def_cache = {"data": None, "ts": 0.0}
_def_lock = _threading.Lock()
_DEF_TTL = 60


def get_defender_status() -> dict:
    """Windows Defender / endpoint-protection posture. Cached; one reader at a
    time. Reports available=False on non-Defender systems."""
    now = time.time()
    if _def_cache["data"] is not None and (now - _def_cache["ts"]) < _DEF_TTL:
        return _def_cache["data"]
    if _def_lock.acquire(blocking=False):
        try:
            result = _read_defender()
            _def_cache.update(data=result, ts=time.time())
            return result
        finally:
            _def_lock.release()
    return _def_cache["data"] or {"available": False, "note": "Reading Defender status…"}


def _read_defender() -> dict:
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _DEFENDER_PS],
            capture_output=True, text=True, timeout=15)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {"available": False, "note": "PowerShell unavailable"}
    raw = proc.stdout.strip()
    if not raw or "DEF_NA" in raw:
        return {"available": False, "note": "Defender not present (third-party AV?)"}
    try:
        d = json.loads(raw)
    except json.JSONDecodeError:
        return {"available": False, "note": "Could not read Defender status"}
    return {
        "available": True,
        "realtime": bool(d.get("RealTime")),
        "antivirus": bool(d.get("Antivirus")),
        "antispyware": bool(d.get("Antispyware")),
        "service": bool(d.get("Service")),
        "nis": bool(d.get("Nis")),
        "tamper": bool(d.get("Tamper")),
        "sig_age_days": d.get("SigAge"),
        "quick_scan_age_days": d.get("QuickAge"),
        "full_scan_age_days": d.get("FullAge"),
    }


# ---------------------------------------------------------------------------
#  Live traffic / flow statistics (packet-rate + inbound flow monitor)
# ---------------------------------------------------------------------------
def get_flow_stats(connections: dict, listening: list) -> dict:
    """A flow-level view of traffic hitting this host: inbound vs outbound
    external flows and the busiest remote peers ("top talkers"). Combined with
    the packet-rate sampled from net counters, this is the live traffic monitor.

    NOTE: this is flow-level (per-connection) using the OS socket table — it does
    not require a packet-capture driver. True per-packet inspection would need
    Npcap; the architecture leaves room for that, but flow stats already surface
    scans, floods and beaconing without extra drivers."""
    listen_ports = {p["port"] for p in listening}
    inbound = outbound = 0
    talkers: dict[str, dict] = {}
    for c in connections.get("connections", []):
        if not c.get("external"):
            continue
        ip = c.get("remote_ip", "")
        try:
            lport = int(c["local"].rsplit(":", 1)[-1])
        except (ValueError, IndexError):
            lport = -1
        direction = "in" if lport in listen_ports else "out"
        if direction == "in":
            inbound += 1
        else:
            outbound += 1
        if ip:
            t = talkers.setdefault(ip, {"ip": ip, "in": 0, "out": 0, "total": 0,
                                        "process": c.get("process", "")})
            t[direction] += 1
            t["total"] += 1
    top = sorted(talkers.values(), key=lambda x: x["total"], reverse=True)[:8]
    return {"inbound": inbound, "outbound": outbound,
            "external": connections.get("external", 0), "top_talkers": top}
