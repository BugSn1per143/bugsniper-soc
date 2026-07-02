"""
firewall.py
-----------
Active response: block attacker IPs / risky ports via the Windows Firewall
(netsh advfirewall), and terminate malicious processes.

All firewall rules created here are prefixed "BugSniper SOC" and tracked in a
local ledger (./data/blocked.json) so the dashboard can list and undo them.

NOTE: every action here requires Administrator rights. is_admin() lets the API
report that clearly instead of failing silently.
"""

from __future__ import annotations

import ctypes
import ipaddress
import json
import subprocess
import threading
import time
from pathlib import Path

import psutil

from .config import DATA_DIR
from . import config, eventlog, notifier

LEDGER = DATA_DIR / "blocked.json"
RULE_PREFIX = "BugSniper SOC"
_lock = threading.Lock()


def _valid_ip(ip: str) -> bool:
    """True only for a well-formed IPv4/IPv6 address. Guards netsh against
    malformed / injected values ever reaching a firewall rule."""
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except (ValueError, AttributeError):
        return False

# IPs the SOC must NEVER block (loopback, private/LAN, link-local) so an
# auto-block can't lock you out of your own network or gateway.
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


# ---------------------------------------------------------------------------
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run(args: list[str]) -> tuple[bool, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=15)
        ok = p.returncode == 0
        return ok, (p.stdout + p.stderr).strip()
    except Exception as e:  # noqa: BLE001
        return False, str(e)


# ---------------------------------------------------------------------------
#  Ledger
# ---------------------------------------------------------------------------
def _read_ledger() -> list[dict]:
    if LEDGER.exists():
        try:
            return json.loads(LEDGER.read_text("utf-8"))
        except (json.JSONDecodeError, OSError):
            return []
    return []


def _write_ledger(items: list[dict]):
    LEDGER.write_text(json.dumps(items, indent=2), "utf-8")


def list_rules() -> list[dict]:
    with _lock:
        return _read_ledger()


def blocked_ips() -> set[str]:
    return {r["value"] for r in list_rules() if r["type"] == "ip"}


def _add_to_ledger(entry: dict):
    items = _read_ledger()
    items = [r for r in items if r["name"] != entry["name"]]
    items.append(entry)
    _write_ledger(items)


# ---------------------------------------------------------------------------
#  Actions
# ---------------------------------------------------------------------------
def block_ip(ip: str, note: str = "", minutes: int = 0) -> dict:
    if not is_admin():
        return {"ok": False, "error": "Administrator rights required to modify the firewall."}
    ip = (ip or "").strip()
    if not _valid_ip(ip):
        return {"ok": False, "error": f"Refusing to block malformed address {ip!r}."}
    if _is_private(ip):
        return {"ok": False, "error": f"Refusing to block private/LAN address {ip}."}
    name = f"{RULE_PREFIX} Block IP {ip}"
    fw_cfg = config.load().get("firewall", {})
    with _lock:
        items = _read_ledger()
        prior = next((r for r in items if r["type"] == "ip" and r["value"] == ip), None)
        hits = (prior.get("hits", 1) + 1) if prior else 1
        # Repeat offender: an IP we've blocked before and is back again gets a
        # PERMANENT block instead of another expiring lease.
        if prior and fw_cfg.get("repeat_escalate", True):
            minutes = 0
            note = (note + " · repeat offender → permanent").strip(" ·")
        expires = time.time() + minutes * 60 if minutes and minutes > 0 else 0
        # Idempotent: if it's already actively blocked (and not a re-offense we're
        # escalating), don't stack duplicate rules.
        if prior and ip in _live_blocked_ips(items) and not (prior.get("expires") and fw_cfg.get("repeat_escalate", True)):
            return {"ok": True, "message": f"{ip} is already blocked.", "already": True}
        ok_in, out_in = _run(["netsh", "advfirewall", "firewall", "add", "rule",
                              f"name={name} (in)", "dir=in", "action=block",
                              f"remoteip={ip}"])
        ok_out, out_out = _run(["netsh", "advfirewall", "firewall", "add", "rule",
                               f"name={name} (out)", "dir=out", "action=block",
                               f"remoteip={ip}"])
        if not (ok_in and ok_out):
            return {"ok": False, "error": out_in or out_out or "netsh failed"}
        _add_to_ledger({"name": name, "type": "ip", "value": ip, "proto": "",
                        "note": note, "created": time.time(), "expires": expires,
                        "hits": hits})
    suffix = (" permanently (repeat offender)" if hits > 1 and not expires
              else f" for {minutes} min" if expires else "")
    return {"ok": True, "message": f"Blocked IP {ip} (inbound + outbound){suffix}."}


def _live_blocked_ips(items: list[dict]) -> set[str]:
    """IPs in the ledger that are currently in force (no expired lease)."""
    now = time.time()
    return {r["value"] for r in items
            if r["type"] == "ip" and not (r.get("expires") and now >= r["expires"])}


def block_port(port: int, proto: str = "TCP", note: str = "") -> dict:
    if not is_admin():
        return {"ok": False, "error": "Administrator rights required to modify the firewall."}
    proto = proto.upper()
    name = f"{RULE_PREFIX} Block Port {proto} {port}"
    with _lock:
        ok, out = _run(["netsh", "advfirewall", "firewall", "add", "rule",
                       f"name={name}", "dir=in", "action=block",
                       f"protocol={proto}", f"localport={port}"])
        if not ok:
            return {"ok": False, "error": out or "netsh failed"}
        _add_to_ledger({"name": name, "type": "port", "value": str(port),
                        "proto": proto, "note": note, "created": time.time()})
    return {"ok": True, "message": f"Blocked inbound {proto} port {port}."}


def remove_rule(name: str) -> dict:
    if not is_admin():
        return {"ok": False, "error": "Administrator rights required to modify the firewall."}
    with _lock:
        items = _read_ledger()
        target = next((r for r in items if r["name"] == name), None)
        if not target:
            return {"ok": False, "error": "Rule not found in ledger."}
        # IP rules created two sub-rules ("(in)" / "(out)").
        names = [f"{name} (in)", f"{name} (out)"] if target["type"] == "ip" else [name]
        for n in names:
            _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={n}"])
        _write_ledger([r for r in items if r["name"] != name])
    return {"ok": True, "message": f"Removed rule: {name}"}


# ---------------------------------------------------------------------------
#  Automatic response
# ---------------------------------------------------------------------------
_auto_attempted: dict[str, float] = {}   # ip -> ts of last auto-block attempt
_AUTO_RETRY = 600                         # don't re-attempt a failed block for 10 min


def auto_block_ip(ip: str, note: str = "auto-blocked by SOC", minutes: int = 0) -> dict | None:
    """Block an attacker automatically. Safe to call every poll: it no-ops if
    not admin, if the IP is private, already blocked, or recently attempted.
    `minutes` > 0 makes it a temporary (self-expiring) block. Returns the block
    result dict the first time it acts, else None."""
    if not is_admin() or _is_private(ip):
        return None
    now = time.time()
    if ip in blocked_ips():
        return None
    if (now - _auto_attempted.get(ip, 0)) < _AUTO_RETRY:
        return None
    _auto_attempted[ip] = now
    return block_ip(ip, note, minutes=minutes)


# ---------------------------------------------------------------------------
#  Smart firewall: expiry reaper + Windows Firewall enforcement
# ---------------------------------------------------------------------------
def reap_expired() -> int:
    """Remove SOC block rules whose temporary lease has expired and log the
    auto-unblock. Returns how many were lifted."""
    if not is_admin():
        return 0
    now = time.time()
    lifted = []
    with _lock:
        items = _read_ledger()
        keep, expired = [], []
        for r in items:
            exp = r.get("expires") or 0
            (expired if (exp and now >= exp) else keep).append(r)
        for r in expired:
            names = [f"{r['name']} (in)", f"{r['name']} (out)"] if r["type"] == "ip" else [r["name"]]
            for n in names:
                _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={n}"])
        if expired:
            _write_ledger(keep)
            lifted = expired
    for r in lifted:
        eventlog.record("unblock", r.get("value", r["name"]), {
            "ip": r.get("value", ""), "action": "auto-unblock (lease expired)",
            "detail": f"Temporary block on {r.get('value','')} expired and was lifted.",
        }, force=True)
    return len(lifted)


# ---------------------------------------------------------------------------
#  24/7 watchdog: self-healing enforcement + firewall-tamper detection
# ---------------------------------------------------------------------------
_watchdog = {"heals": 0, "last_heal": "", "tamper": False,
             "last_tamper": "", "profiles_enabled": None}


def _rule_exists(name: str) -> bool:
    ok, out = _run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"])
    return ok and "No rules match" not in out


def enforce_ledger() -> int:
    """Self-healing: make sure every still-active block in our ledger really
    exists in the Windows Firewall. If an attacker (or a curious user) deletes a
    SOC rule out from under us, we put it straight back — so a block genuinely
    stays a block 24/7. Returns how many rules were re-created."""
    if not is_admin() or not config.load().get("firewall", {}).get("self_heal", True):
        return 0
    now = time.time()
    healed = 0
    with _lock:
        items = _read_ledger()
        for r in items:
            exp = r.get("expires") or 0
            if exp and now >= exp:
                continue  # expired lease — the reaper handles it, don't resurrect
            if r["type"] == "ip":
                pairs = [(f"{r['name']} (in)", "in"), (f"{r['name']} (out)", "out")]
                for rname, direction in pairs:
                    if not _rule_exists(rname):
                        ok, _ = _run(["netsh", "advfirewall", "firewall", "add", "rule",
                                      f"name={rname}", f"dir={direction}", "action=block",
                                      f"remoteip={r['value']}"])
                        healed += int(ok)
            else:
                if not _rule_exists(r["name"]):
                    ok, _ = _run(["netsh", "advfirewall", "firewall", "add", "rule",
                                  f"name={r['name']}", "dir=in", "action=block",
                                  f"protocol={r.get('proto','TCP')}", f"localport={r['value']}"])
                    healed += int(ok)
    if healed:
        _watchdog["heals"] += healed
        _watchdog["last_heal"] = time.strftime("%Y-%m-%d %H:%M:%S")
        eventlog.record("firewall", "self-heal", {
            "severity": "high", "action": "rule-restored",
            "detail": f"Restored {healed} SOC firewall block rule(s) that had been deleted.",
        }, force=True)
    return healed


def check_tamper() -> bool:
    """Detect the Windows Firewall being switched OFF. On a fresh disable it logs
    a high-severity incident + notifies, and (if configured + admin) turns the
    firewall back on. Returns True when tampering is currently detected."""
    cfg = config.load().get("firewall", {})
    if not cfg.get("tamper_watch", True):
        return False
    prof = firewall_profiles()
    if not prof.get("available"):
        return False
    disabled = [p["name"] for p in prof["profiles"] if not p["enabled"]]
    was_ok = _watchdog["profiles_enabled"]
    _watchdog["profiles_enabled"] = not disabled
    _watchdog["tamper"] = bool(disabled)
    # Only fire on a fresh transition (was fully-on / unknown -> now disabled).
    if disabled and was_ok is not False:
        _watchdog["last_tamper"] = time.strftime("%Y-%m-%d %H:%M:%S")
        detail = f"Windows Firewall turned OFF on: {', '.join(disabled)}."
        reenabled = ""
        if cfg.get("auto_reenable") and is_admin():
            res = enable_firewall_profiles()
            reenabled = " Auto-re-enabled by SOC." if res.get("ok") else ""
            if res.get("ok"):
                _watchdog["tamper"] = False
                _watchdog["profiles_enabled"] = True
        notifier.process([{
            "id": "firewall-tamper", "severity": "critical", "category": "Attack",
            "title": "🔥 Firewall disabled (tamper)", "detail": detail + reenabled,
            "source": "firewall-watchdog", "time": time.time(),
        }])
        eventlog.record("firewall", "tamper", {
            "severity": "critical", "title": "Firewall disabled",
            "action": "tamper-detected", "detail": detail + reenabled,
        }, force=True)
    return bool(disabled)


def watchdog_status() -> dict:
    return dict(_watchdog)


def firewall_profiles() -> dict:
    """State of the three Windows Firewall profiles (Domain/Private/Public)."""
    try:
        p = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=12)
        data = json.loads(p.stdout.strip() or "[]")
        if isinstance(data, dict):
            data = [data]
        profiles = [{"name": d.get("Name", "?"), "enabled": bool(d.get("Enabled"))} for d in data]
        all_on = bool(profiles) and all(x["enabled"] for x in profiles)
        return {"profiles": profiles, "all_on": all_on, "available": True}
    except Exception:  # noqa: BLE001
        return {"profiles": [], "all_on": False, "available": False}


def enable_firewall_profiles() -> dict:
    if not is_admin():
        return {"ok": False, "error": "Administrator rights required to enable the firewall."}
    ok, out = _run(["netsh", "advfirewall", "set", "allprofiles", "state", "on"])
    if ok:
        eventlog.record("firewall", "enable", {
            "action": "firewall-enabled",
            "detail": "Windows Firewall enabled on all profiles by SOC.",
        }, force=True)
    return {"ok": ok, "message": "Windows Firewall enabled on all profiles." if ok else "",
            "error": "" if ok else (out or "netsh failed")}


def start_reaper(interval: int = 30):
    """Start the 24/7 firewall watchdog thread. Every cycle it (1) lifts expired
    temporary blocks, (2) self-heals — re-creating any SOC block rule that was
    deleted out from under us, and (3) watches for the Windows Firewall being
    switched off (tamper). So active-response blocks stay genuinely enforced
    around the clock, not just at the moment they're applied."""
    def _loop():
        while True:
            try:
                every = int(config.load().get("firewall", {}).get("watchdog_seconds", interval))
            except Exception:  # noqa: BLE001
                every = interval
            for step in (reap_expired, enforce_ledger, check_tamper):
                try:
                    step()
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(max(5, every))
    threading.Thread(target=_loop, daemon=True, name="soc-fw-watchdog").start()


def kill_process(pid: int) -> dict:
    try:
        p = psutil.Process(pid)
        name = p.name()
        p.terminate()
        try:
            p.wait(timeout=3)
        except psutil.TimeoutExpired:
            p.kill()
        return {"ok": True, "message": f"Terminated {name} (PID {pid})."}
    except psutil.NoSuchProcess:
        return {"ok": False, "error": "Process no longer exists."}
    except psutil.AccessDenied:
        return {"ok": False, "error": "Access denied — run as Administrator to kill this process."}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}
