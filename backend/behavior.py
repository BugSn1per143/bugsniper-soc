"""
behavior.py
-----------
Behaviour EDR — catch hidden, "fileless" and living-off-the-land attacks the
way an enterprise endpoint agent does: by watching what processes *do*, not what
they're called. A signature scanner (Defender) has to recognise a known-bad
file; this watches behaviour, so it can flag a brand-new threat — often before
any scan would, and even when the payload only ever lives in memory.

Signals (each maps to a MITRE ATT&CK technique):

  • LOLBins abuse        powershell -enc / -w hidden, IEX DownloadString,
                         mshta http, rundll3​2 javascript:, regsvr32 scrobj,
                         certutil -urlcache/-decode, bitsadmin /transfer,
                         wmic process call create   (T1059 / T1218)
  • Suspicious lineage   Office / browser spawning a shell or script host —
                         the classic macro / exploit foothold   (T1566 / T1059)
  • Masquerading         a process using a trusted system name (svchost.exe,
                         lsass.exe …) but running from the wrong folder (T1036)
  • Beaconing            a hidden / temp-folder binary holding a live external
                         connection — likely C2   (T1071 / T1573)
  • Run-from-temp        executables launched from Temp/Downloads/AppData and
                         talking to the network   (T1204)

Runs in a background sampler (every few seconds) and caches its verdict, so the
snapshot endpoint just reads `status()`. On the highest-confidence signals it
will auto-kill the process if the user armed `behavior.auto_kill_critical`.
Never raises.
"""

from __future__ import annotations

import os
import threading
import time

import psutil

from . import config, eventlog, firewall, notifier

# Shells / script hosts that are suspicious when spawned by a document/browser.
_SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe",
           "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
           "certutil.exe", "bitsadmin.exe", "wmic.exe", "msbuild.exe"}

# Parents that should rarely launch a shell — doing so is a strong foothold sign.
_DOC_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
                "onenote.exe", "msaccess.exe", "mspub.exe", "wscript.exe",
                "chrome.exe", "msedge.exe", "firefox.exe", "acrobat.exe",
                "acrord32.exe"}

# Command-line fragments that betray fileless / download-and-run behaviour.
_BAD_FRAGMENTS = [
    ("-enc", "encoded PowerShell command"),
    ("-encodedcommand", "encoded PowerShell command"),
    ("frombase64string", "base64-decoded payload"),
    ("downloadstring", "in-memory download (IEX)"),
    ("downloadfile", "remote file download"),
    ("invoke-expression", "Invoke-Expression execution"),
    ("iex(", "Invoke-Expression execution"),
    ("-w hidden", "hidden-window PowerShell"),
    ("-windowstyle hidden", "hidden-window PowerShell"),
    ("-nop ", "PowerShell no-profile stealth"),
    ("bypass", "execution-policy bypass"),
    ("urlcache", "certutil URL download"),
    ("-decode", "certutil decode"),
    ("scrobj.dll", "regsvr32 scriptlet (Squiblydoo)"),
    ("javascript:", "rundll32/mshta script execution"),
    ("vbscript:", "script-protocol execution"),
    ("bitsadmin", "BITS download job"),
    ("process call create", "WMIC remote process spawn"),
    ("hidden", "hidden execution"),
]

# Trusted system process names + where they legitimately live.
_SYSTEM32 = (os.environ.get("SystemRoot", r"C:\Windows") + r"\system32").lower()
_WINDIR = os.environ.get("SystemRoot", r"C:\Windows").lower()
_TRUSTED_NAMES = {"svchost.exe", "lsass.exe", "services.exe", "csrss.exe",
                  "winlogon.exe", "wininit.exe", "smss.exe", "spoolsv.exe",
                  "taskhostw.exe", "dwm.exe", "explorer.exe"}

# Folders a *user-executed* dropper typically runs from. Deliberately NOT
# including ProgramData / AppData\Local\Programs — legit signed software (e.g.
# Windows Defender's MsMpEng.exe, Teams, Slack) lives there and makes normal
# outbound connections, which would be a false positive.
_SUSP_PATHS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\temp\\",
               "\\tmp\\", "\\downloads\\", "\\users\\public\\", "\\$recycle.bin\\")

# Signed system / security processes that legitimately reach the network — never
# flag these as beaconing even if a path heuristic would otherwise match.
_NET_SAFE = {"msmpeng.exe", "nissrv.exe", "mpcmdrun.exe", "smartscreen.exe",
             "securityhealthservice.exe", "msmpeng", "svchost.exe"}

_ATTACK = {  # technique tagging for the detail string
    "lolbin": ("T1059", "Command & Scripting Interpreter"),
    "lineage": ("T1566", "Phishing / macro foothold"),
    "masq": ("T1036", "Masquerading"),
    "beacon": ("T1071", "C2 over application layer"),
    "temp": ("T1204", "User-execution from temp"),
}

_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class _EDR:
    def __init__(self):
        self.lock = threading.Lock()
        self.findings: list[dict] = []
        self.killed: set[int] = set()
        self.last_scan = 0.0
        self.started = False

    def _aid(self, pid, kind):
        return f"beh-{kind}-{pid}"

    def _maybe_kill(self, pid: int, name: str, why: str, sev: str):
        cfg = config.load().get("behavior", {})
        if not cfg.get("auto_kill_critical", True) or sev != "critical":
            return ""
        if pid in self.killed:
            return "already neutralised"
        res = firewall.kill_process(pid)
        if res.get("ok"):
            self.killed.add(pid)
            eventlog.record("behavior", f"{name}:{pid}", {
                "severity": sev, "title": f"Auto-killed {name}",
                "detail": why, "action": "killed",
            }, force=True)
            return "auto-killed"
        return "kill-failed"

    def scan(self):
        cfg = config.load().get("behavior", {})
        if not cfg.get("enabled", True):
            with self.lock:
                self.findings = []
            return

        # Build a pid -> name map and an external-connection set up front.
        names: dict[int, str] = {}
        for p in psutil.process_iter(["pid", "name"]):
            names[p.info["pid"]] = (p.info["name"] or "?")

        ext_conn_pids: dict[int, str] = {}
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.status == "ESTABLISHED" and c.raddr and c.pid:
                    ip = c.raddr.ip
                    if not _is_private(ip):
                        ext_conn_pids[c.pid] = f"{ip}:{c.raddr.port}"
        except (psutil.AccessDenied, PermissionError):
            pass

        findings: list[dict] = []
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "ppid"]):
            try:
                info = p.info
                pid = info["pid"]
                name = (info["name"] or "?")
                low = name.lower()
                exe = (info["exe"] or "")
                exel = exe.lower()
                cl = " ".join(info.get("cmdline") or []).lower()
                ppid = info.get("ppid") or 0
                pname = names.get(ppid, "").lower()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

            sev = None
            kind = None
            reason = None

            # 1) Masquerading — trusted name from an untrusted folder.
            if low in _TRUSTED_NAMES and exel:
                in_sys = exel.startswith(_SYSTEM32) or exel.startswith(_WINDIR)
                if not in_sys:
                    sev, kind = "critical", "masq"
                    reason = f"'{name}' running from {exe} (not System32) — impersonating a system process"

            # 2) LOLBins / fileless command lines.
            if not reason and low in _SHELLS:
                for frag, label in _BAD_FRAGMENTS:
                    if frag in cl:
                        sev = "high"
                        kind = "lolbin"
                        reason = f"{name}: {label}"
                        # encoded + network or hidden = critical
                        if (("enc" in frag or "downloadstring" in frag
                             or "frombase64string" in frag) and pid in ext_conn_pids):
                            sev = "critical"
                        break

            # 3) Suspicious lineage — document/browser spawning a shell.
            if not reason and low in _SHELLS and pname in _DOC_PARENTS:
                sev = "critical" if pid in ext_conn_pids else "high"
                kind = "lineage"
                reason = f"{names.get(ppid,'parent')} spawned {name} — macro/exploit foothold pattern"

            # 4) Beaconing — hidden/temp binary holding an external connection.
            if not reason and pid in ext_conn_pids and exel and low not in _NET_SAFE:
                if any(s in exel for s in _SUSP_PATHS):
                    sev = "high"
                    kind = "temp"
                    reason = (f"{name} from {exe} is connected out to "
                              f"{ext_conn_pids[pid]} — possible C2 / dropper")

            if not reason:
                continue

            tid, tname = _ATTACK.get(kind, ("", ""))
            action = self._maybe_kill(pid, name, reason, sev)
            detail = reason + (f"  [{tid} {tname}]" if tid else "")
            if action:
                detail += f" — {action}"
            findings.append({
                "id": self._aid(pid, kind),
                "pid": pid, "name": name, "exe": exe,
                "severity": sev, "category": "Intrusion",
                "kind": kind, "technique": f"{tid} {tname}".strip(),
                "title": _title(kind, name),
                "detail": detail, "source": f"proc:{pid}",
                "remote": ext_conn_pids.get(pid, ""), "action": action,
                "time": time.time(),
            })

            if sev == "critical" and action in ("auto-killed",):
                notifier.process([{
                    "id": self._aid(pid, kind), "severity": "critical",
                    "title": "🧬 " + _title(kind, name), "detail": detail,
                }])

        findings.sort(key=lambda f: _RANK.get(f["severity"], 0), reverse=True)
        with self.lock:
            self.findings = findings
            self.last_scan = time.time()

    def loop(self):
        while True:
            try:
                self.scan()
            except Exception:
                pass
            time.sleep(4)

    def status(self) -> dict:
        cfg = config.load().get("behavior", {})
        with self.lock:
            findings = list(self.findings)
        # Each behavioural finding is also a live alert (category Intrusion ->
        # counts toward the threat gauge), so the gauge reacts to fileless/C2.
        alerts = [{
            "id": f["id"], "severity": f["severity"], "category": "Intrusion",
            "title": "🧬 " + f["title"], "detail": f["detail"],
            "source": f["source"], "time": f["time"],
        } for f in findings]
        return {
            "enabled": bool(cfg.get("enabled", True)),
            "auto_kill_critical": bool(cfg.get("auto_kill_critical", True)),
            "findings": findings,
            "count": len(findings),
            "last_scan": self.last_scan,
            "alerts": alerts,
        }


def _title(kind: str, name: str) -> str:
    return {
        "masq": f"Masquerading process: {name}",
        "lolbin": f"Fileless / LOLBin abuse: {name}",
        "lineage": f"Suspicious process lineage: {name}",
        "beacon": f"Possible C2 beaconing: {name}",
        "temp": f"Network activity from temp binary: {name}",
    }.get(kind, f"Behavioural threat: {name}")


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


_edr = _EDR()


def start():
    if _edr.started:
        return
    _edr.started = True
    threading.Thread(target=_edr.loop, daemon=True, name="soc-behavior").start()


def status() -> dict:
    return _edr.status()
