"""
config.py
---------
Persistent configuration for BugSniper SOC (email/SMTP settings + detection
thresholds). Stored as JSON in ./data/config.json so the user can edit it from
the dashboard's Settings panel.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

# Config + incident log must persist across restarts and be writable, so they
# live beside the running program. When frozen into a single .exe, that means
# next to the .exe itself (NOT sys._MEIPASS, which is a temp dir wiped on exit).
if getattr(sys, "frozen", False):
    DATA_DIR = Path(sys.executable).resolve().parent / "data"
else:
    DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_PATH = DATA_DIR / "config.json"

_lock = threading.RLock()  # reentrant: save() calls load() while holding it

DEFAULTS = {
    "email": {
        "enabled": False,
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "username": "",
        "password": "",          # Gmail: use an App Password, not your login pw
        "from_addr": "",
        "to_addr": "",
        "min_severity": "high",  # critical | high | medium | low
    },
    "detection": {
        "bruteforce_failed": 4,   # failed logons from one IP -> brute force
        "portscan_ports": 6,      # distinct local ports from one IP -> scan
        "flood_conns": 25,        # established conns from one IP -> flood
        "external_warn": 20,      # total external conns -> warning
        "recon_ports": 2,         # distinct probed ports -> low-level recon
        "auto_block": False,      # SOC auto-blocks attackers via firewall
        "auto_block_severity": "high",  # min attacker severity to auto-block
        "auto_block_minutes": 60, # temporary block duration (0 = permanent)
    },
    "notifications": {
        "browser": True,
        "sound": True,
    },
    # --- RansomwareGuard: live behavioural ransomware detection + instant kill ---
    "ransomware": {
        "enabled": True,
        "auto_kill": True,        # neutralise the culprit the instant we're sure
        "canary": True,           # plant hidden decoy files (tripwires)
        "canary_desktop": True,   # also seed the Desktop (fastest trip)
        "mass_change_threshold": 25,   # file modify/rename events in window -> burst
        "window_seconds": 8,           # sliding window for the burst counter
        "write_rate_mbps": 12,         # per-process write spike that flags a suspect
    },
    # --- Behaviour EDR: catch hidden background malware before the AV scan does ---
    "behavior": {
        "enabled": True,
        "auto_kill_critical": True,    # auto-kill only on the highest-confidence signals
    },
    # --- Silent-killer diagnostics: why the machine is secretly slow/dying ---
    "diagnostics": {
        "enabled": True,
    },
    # --- Firewall 24/7 watchdog: keep active-response blocks enforced + detect
    #     anyone tampering with the Windows Firewall itself. ---
    "firewall": {
        "self_heal": True,        # re-create any SOC block rule deleted out from under us
        "tamper_watch": True,     # detect + log if a firewall profile gets turned OFF
        "auto_reenable": False,   # (admin) turn the firewall back ON automatically if disabled
        "watchdog_seconds": 30,   # how often the watchdog reaps/enforces/checks tamper
        "repeat_escalate": True,  # a repeat offender (blocked before) becomes a permanent block
    },
}


def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load() -> dict:
    with _lock:
        if CONFIG_PATH.exists():
            try:
                return _merge(DEFAULTS, json.loads(CONFIG_PATH.read_text("utf-8")))
            except (json.JSONDecodeError, OSError):
                pass
        return json.loads(json.dumps(DEFAULTS))


def save(patch: dict) -> dict:
    """Merge a partial config into the stored one and persist it."""
    with _lock:
        current = load()
        merged = _merge(current, patch)
        CONFIG_PATH.write_text(json.dumps(merged, indent=2), "utf-8")
        return merged


def public() -> dict:
    """Config safe to send to the browser (password masked)."""
    cfg = load()
    if cfg["email"].get("password"):
        cfg["email"]["password"] = "********"
    return cfg
