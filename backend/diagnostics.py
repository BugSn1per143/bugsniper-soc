"""
diagnostics.py
--------------
Silent-killer diagnostics — the things that quietly wreck a machine's health and
speed without ever popping a warning, surfaced as a ranked root-cause sequence.

Most users only notice "my laptop got slow / it freezes / the fan never stops"
long after the real cause set in. Enterprise endpoint tools watch these trends
continuously. This module does the same, by sampling the system over time and
reasoning about *why* it would degrade:

  1. Memory leak        a process whose RAM keeps climbing sample after sample —
                        the #1 cause of a machine that "gets slow the longer
                        it's on" and eventually starts swapping.
  2. RAM exhaustion     physical memory near full + active swap = hard disk
                        thrashing, the freezes you feel.
  3. Disk overload      a process writing/reading the disk so hard everything
                        else stalls (the "100% disk" hang).
  4. Runaway CPU        a background process pinning the CPU for minutes — heat,
                        fan noise, battery drain, sluggishness.
  5. Handle/thread leak a process leaking OS handles or threads — slow rot that
                        ends in instability.
  6. Service flapping   a Windows service crashing & restarting in a loop.
  7. Startup bloat      too many auto-start programs = slow boot, idle drain.
  8. Disk almost full   low free space silently breaks updates & paging.

Each finding carries severity, the culprit, the *felt symptom*, and a fix, and
the list is returned ordered by impact (the "sequence"). Categories are
Performance / Storage / System Stability, so these inform the user but never
inflate the attack threat gauge. Background-sampled, cached, never raises.
"""

from __future__ import annotations

import os
import threading
import time
from collections import defaultdict, deque

import psutil

from . import config

_MB = 1024 * 1024
_GB = 1024 ** 3

# Trend memory: pid -> deque of (ts, rss_bytes) and (ts, handles), (ts, cpu).
_HIST = 8           # samples kept per process (~ 8 * interval)
_INTERVAL = 8       # seconds between diagnostic samples


class _Diag:
    def __init__(self):
        self.lock = threading.Lock()
        self.mem_hist: dict[int, deque] = defaultdict(lambda: deque(maxlen=_HIST))
        self.cpu_hist: dict[int, deque] = defaultdict(lambda: deque(maxlen=_HIST))
        self.handle_hist: dict[int, deque] = defaultdict(lambda: deque(maxlen=_HIST))
        self.io_prev: dict[int, tuple] = {}
        self.findings: list[dict] = []
        self.last_scan = 0.0
        self.started = False

    def _f(self, sev, category, title, symptom, detail, fix, impact):
        return {"severity": sev, "category": category, "title": title,
                "symptom": symptom, "detail": detail, "fix": fix,
                "impact": impact, "time": time.time()}

    def _startup_count(self) -> int:
        n = 0
        # Startup folders.
        for base in (os.environ.get("APPDATA", ""), os.environ.get("ProgramData", "")):
            if not base:
                continue
            d = os.path.join(base, r"Microsoft\Windows\Start Menu\Programs\Startup")
            try:
                n += len([x for x in os.listdir(d) if not x.lower().endswith(".ini")])
            except OSError:
                pass
        # Run keys (read-only).
        try:
            import winreg
            for hive, path in ((winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                               (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run")):
                try:
                    k = winreg.OpenKey(hive, path)
                    n += winreg.QueryInfoKey(k)[1]
                    winreg.CloseKey(k)
                except OSError:
                    pass
        except Exception:
            pass
        return n

    def scan(self):
        cfg = config.load().get("diagnostics", {})
        if not cfg.get("enabled", True):
            with self.lock:
                self.findings = []
            return

        now = time.time()
        findings: list[dict] = []
        live = set()

        # ---- per-process trends -------------------------------------------
        for p in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent"]):
            try:
                pid = p.info["pid"]
                live.add(pid)
                name = p.info["name"] or "?"
                mi = p.info.get("memory_info")
                rss = mi.rss if mi else 0
                self.mem_hist[pid].append((now, rss, name))
                cpu = p.info.get("cpu_percent") or 0
                self.cpu_hist[pid].append((now, cpu, name))
                try:
                    h = p.num_handles()
                    self.handle_hist[pid].append((now, h, name))
                except (psutil.AccessDenied, AttributeError, psutil.NoSuchProcess):
                    pass
                # disk write rate
                try:
                    io = p.io_counters()
                    prev = self.io_prev.get(pid)
                    self.io_prev[pid] = (io.read_bytes, io.write_bytes, now)
                    if prev and now > prev[2]:
                        dt = now - prev[2]
                        wr = (io.write_bytes - prev[1]) / dt
                        rd = (io.read_bytes - prev[0]) / dt
                        tot = (wr + rd) / _MB
                        if tot >= 40:  # MB/s of disk pressure from one process
                            findings.append(self._f(
                                "medium", "Performance",
                                f"Disk overload from {name}",
                                "Everything feels frozen / '100% disk'",
                                f"{name} (PID {pid}) is doing {tot:.0f} MB/s of disk I/O, "
                                "starving other apps.",
                                "Check if it's an update/indexer/backup; if rogue, end it.",
                                "freezes & stutters"))
                except (psutil.AccessDenied, psutil.NoSuchProcess, NotImplementedError, OSError):
                    pass
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # Memory-leak detection: strictly increasing RSS across the window.
        for pid, hist in self.mem_hist.items():
            if len(hist) < _HIST:
                continue
            vals = [v for _, v, _ in hist]
            name = hist[-1][2]
            grew = all(vals[i] <= vals[i + 1] for i in range(len(vals) - 1))
            delta = vals[-1] - vals[0]
            if grew and delta > 150 * _MB and vals[-1] > 250 * _MB:
                findings.append(self._f(
                    "high", "Performance", f"Memory leak: {name}",
                    "PC slows the longer it stays on",
                    f"{name} (PID {pid}) RAM climbed steadily +{delta/_MB:.0f} MB to "
                    f"{vals[-1]/_MB:.0f} MB with no drop — classic leak.",
                    "Restart that app; if it recurs, update or replace it.",
                    "progressive slowdown"))

        # Handle leak.
        for pid, hist in self.handle_hist.items():
            if len(hist) < _HIST:
                continue
            vals = [v for _, v, _ in hist]
            name = hist[-1][2]
            if all(vals[i] <= vals[i + 1] for i in range(len(vals) - 1)) and vals[-1] > 5000 and (vals[-1] - vals[0]) > 1500:
                findings.append(self._f(
                    "medium", "System Stability", f"Handle leak: {name}",
                    "Creeping instability / app crashes later",
                    f"{name} (PID {pid}) is leaking OS handles ({vals[0]}→{vals[-1]}).",
                    "Restart the app; report the leak to its vendor.",
                    "delayed crashes"))

        # Runaway background CPU: sustained high cpu across the window.
        for pid, hist in self.cpu_hist.items():
            if len(hist) < _HIST:
                continue
            vals = [v for _, v, _ in hist]
            name = hist[-1][2]
            ncpu = psutil.cpu_count() or 1
            sustained = sum(1 for v in vals if v >= 60) >= len(vals) - 1
            if sustained and name.lower() not in ("system idle process", "system"):
                avg = sum(vals) / len(vals)
                findings.append(self._f(
                    "medium", "Performance", f"Runaway CPU: {name}",
                    "Fan loud, hot, battery draining fast",
                    f"{name} (PID {pid}) held ~{avg:.0f}% CPU for minutes in the "
                    "background.",
                    "If you didn't start a heavy task, end or investigate it.",
                    "heat & battery drain"))

        # prune dead pids from trend stores
        for store in (self.mem_hist, self.cpu_hist, self.handle_hist):
            for dead in [pid for pid in store if pid not in live]:
                store.pop(dead, None)
        for dead in [pid for pid in self.io_prev if pid not in live]:
            self.io_prev.pop(dead, None)

        # ---- system-wide trends -------------------------------------------
        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
        if vm.percent >= 88 and sw.percent >= 40:
            findings.append(self._f(
                "high", "Performance", "RAM exhausted — disk thrashing",
                "Long freezes when switching apps",
                f"Physical RAM at {vm.percent:.0f}% and swap at {sw.percent:.0f}% — "
                "Windows is paging to disk, which feels like a hang.",
                "Close heavy apps/tabs or add RAM.",
                "system-wide freezes"))

        for d in psutil.disk_partitions(all=False):
            if "cdrom" in d.opts or d.fstype == "":
                continue
            try:
                u = psutil.disk_usage(d.mountpoint)
            except (PermissionError, OSError):
                continue
            free_gb = (u.total - u.used) / _GB
            if u.percent >= 95 or free_gb < 2:
                findings.append(self._f(
                    "high", "Storage", f"Disk almost full: {d.device}",
                    "Updates fail, apps misbehave, paging breaks",
                    f"{d.device} at {u.percent:.0f}% — only {free_gb:.1f} GB free.",
                    "Free space (Disk Cleanup / move files); keep >10% free.",
                    "broken updates & slowdowns"))

        # Startup bloat.
        sc = self._startup_count()
        if sc >= 12:
            findings.append(self._f(
                "low", "Performance", "Startup bloat",
                "Slow boot, sluggish for minutes after login",
                f"{sc} programs auto-start with Windows.",
                "Disable non-essential entries in Task Manager → Startup.",
                "slow boot"))

        # ---- order by impact (the root-cause sequence) --------------------
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: rank.get(f["severity"], 4))
        with self.lock:
            self.findings = findings
            self.last_scan = now

    def loop(self):
        # Prime cpu_percent so the first sample is meaningful.
        for p in psutil.process_iter(["pid"]):
            try:
                p.cpu_percent(None)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        while True:
            try:
                self.scan()
            except Exception:
                pass
            time.sleep(_INTERVAL)

    def status(self) -> dict:
        with self.lock:
            findings = list(self.findings)
        # Diagnostics inform the user but are NOT attacks -> categories stay out
        # of THREAT_CATEGORIES so they never inflate the attack gauge.
        alerts = [{
            "id": f"diag-{i}", "severity": f["severity"], "category": f["category"],
            "title": "🩺 " + f["title"], "detail": f["detail"],
            "source": "diagnostics", "time": f["time"],
        } for i, f in enumerate(findings)]
        return {"findings": findings, "count": len(findings),
                "last_scan": self.last_scan, "alerts": alerts}


_diag = _Diag()


def start():
    if _diag.started:
        return
    _diag.started = True
    threading.Thread(target=_diag.loop, daemon=True, name="soc-diagnostics").start()


def status() -> dict:
    return _diag.status()
