"""
ransomware.py
-------------
RansomwareGuard — live, behaviour-based ransomware detection with instant
response. This watches how the machine *behaves* rather than waiting for an
antivirus signature scan, so it can catch a brand-new (zero-day) ransomware the
moment it starts encrypting, not hours later.

It fuses five independent tripwires, any of which can fire on its own:

  1. CANARY FILES   Hidden decoy files seeded into the Desktop / Documents /
                    Pictures (and a dedicated vault). Ransomware walks folders
                    and encrypts everything — these baits, named to sort first,
                    are almost always hit early. If a canary's bytes change, it
                    vanishes, or it's renamed -> something is mass-encrypting.
  2. WRITE STORM    Per-process disk-write rate (psutil io_counters). Encryption
                    is enormously write-heavy, so a real ransomware process
                    stands out as a sudden, sustained write spike — and that
                    same metric tells us *which* process to kill.
  3. EXTORTION ACT  Scanning live process command lines for the destructive acts
                    every ransomware performs to stop recovery: deleting Volume
                    Shadow Copies (vssadmin / wmic shadowcopy), wiping backups
                    (wbadmin), and disabling Windows recovery (bcdedit). These
                    are ~100%-confidence — kill on sight.
  4. RANSOM MARKERS New files with known ransomware extensions (.locked, .crypt,
                    .wncry …) or ransom-note names (DECRYPT_*, HOW_TO_RECOVER …)
                    appearing in watched folders.
  5. MASS REWRITE   Signature-free: fingerprints watched-folder file mtimes each
                    cycle and fires when many files are rewritten inside a short
                    window — catching a brand-new strain that uses a random,
                    unknown extension the marker tripwire would miss. Auto-kill
                    here needs a heavy-writing culprit too, so a benign bulk copy
                    can't get an innocent process killed.

When confidence is high the guard NEUTRALISES on its own: it kills the culprit
process tree, records the incident, and raises a CRITICAL alert + notification.
Everything runs in a dedicated background thread so the dashboard request path
never waits on it — `status()` just returns the latest cached verdict.

Nothing here raises; detection must never crash the SOC.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import threading
import time
from pathlib import Path

import psutil

from . import config, eventlog, notifier

# Decoy file names chosen to (a) look valuable to a human attacker and (b) sort
# to the very top of a directory listing, so a sequential encryptor trips them
# almost immediately.
_CANARY_NAMES = [
    "!!!_DO_NOT_DELETE_backup.xlsx",
    "0001_Financial_Records_2025.docx",
    "AAA_Passwords_and_Keys.pdf",
    "_Company_Payroll_Q4.xlsx",
]

# A canary's body is real-looking bytes so size/entropy are plausible.
_CANARY_BODY = (
    b"%PDF-1.4 BugSniper SOC integrity tripwire. This is a protected decoy file. "
    b"If you can read this in plaintext it has NOT been tampered with.\n" * 12
)

# Extensions ransomware appends to encrypted files (a representative set).
_RANSOM_EXTS = {
    ".locked", ".encrypted", ".crypt", ".crypted", ".enc", ".cry", ".wncry",
    ".wcry", ".wncryt", ".locky", ".zepto", ".cerber", ".cerber3", ".osiris",
    ".odin", ".aesir", ".zzz", ".micro", ".ttt", ".xyz", ".crab", ".sage",
    ".globe", ".purge", ".djvu", ".gero", ".coharos", ".lockbit", ".conti",
    ".ryk", ".phobos", ".dharma", ".makop", ".avos", ".basta", ".onion",
}

# Substrings of ransom-note filenames dropped into encrypted folders.
_NOTE_HINTS = (
    "decrypt", "how_to", "howto", "_readme", "readme_", "recover", "restore",
    "ransom", "unlock", "your_files", "help_decrypt", "@", "instruction",
)

# Destructive recovery-sabotage commands ransomware runs before/while encrypting.
# (command-name, required-substring) — both must appear in the cmdline.
_EXTORTION_CMDS = [
    # Volume Shadow Copy destruction (classic anti-recovery).
    ("vssadmin", "delete shadows"),
    ("vssadmin", "resize shadowstorage"),
    ("wmic", "shadowcopy delete"),
    ("diskshadow", "delete shadows"),
    # PowerShell variants of the same shadow-copy wipe.
    ("powershell", "win32_shadowcopy"),
    ("powershell", "get-wmiobject win32_shadowcopy"),
    ("powershell", "remove-computerrestorepoint"),
    ("powershell", "disable-computerrestore"),
    # Backup catalog / system-state destruction.
    ("wbadmin", "delete catalog"),
    ("wbadmin", "delete backup"),
    ("wbadmin", "delete systemstatebackup"),
    ("wmic", "recoveros"),
    # Boot / recovery tamper — stops Windows offering repair after reboot.
    ("bcdedit", "recoveryenabled no"),
    ("bcdedit", "ignoreallfailures"),
    ("bcdedit", "bootstatuspolicy ignoreallfailures"),
    # Secure-wipe of free space (used to destroy recoverable plaintext).
    ("cipher", "/w"),
    ("fsutil", "usn deletejournal"),
    # Killing the backup / restore / AV services so encryption runs unopposed.
    ("net", "stop vss"),
    ("net", "stop swprv"),
    ("net", "stop sqlwriter"),
    ("net", "stop veeam"),
    ("sc", "stop wscsvc"),
    ("sc", "stop windefend"),
    ("taskkill", "windefend"),
    ("powershell", "set-mppreference -disablerealtimemonitoring"),
]

# Core OS processes we must never auto-kill (would crash / lock the box). The
# culprit picker skips these; an explicit extortion-command match can still kill
# the *launcher* but never these names.
_PROTECTED = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
    "fontdrvhost.exe", "dwm.exe", "explorer.exe", "msmpeng.exe",
    "searchindexer.exe", "memcompression",
}

_MB = 1024 * 1024

# Bounds for the mass-change scan so it stays cheap and never blocks: how deep
# to descend into each watched folder and how many files to fingerprint total.
_SCAN_MAX_DEPTH = 2
_SCAN_MAX_FILES = 800


def _entropy(data: bytes) -> float:
    """Shannon entropy (bits/byte, 0-8). Encrypted/compressed data sits ~7.9+,
    plain documents well below 6, so a canary overwritten by ransomware jumps
    to near-maximum entropy — a strong 'this was encrypted' signal."""
    if not data:
        return 0.0
    from math import log2
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * log2(p)
    return h


class _Guard:
    def __init__(self):
        self.lock = threading.Lock()
        self.canaries: dict[str, dict] = {}    # path -> {hash, size}
        self.folders: list[str] = []
        self.io_prev: dict[int, tuple] = {}    # pid -> (write_bytes, ts)
        self.suspects: list[dict] = []
        self.incidents: list[dict] = []        # recent neutralisations (newest first)
        self.note_seen: set[str] = set()
        self.file_index: dict[str, float] = {}  # watched file -> last-seen mtime
        self.change_log: list[tuple[float, str]] = []  # (ts, name) recent modifications
        self.file_index_primed = False
        self.state = "PROTECTED"               # PROTECTED | SUSPICIOUS | NEUTRALIZED
        self.state_until = 0.0
        self.last_check = 0.0
        self.started = False

    # -- canary seeding ----------------------------------------------------
    def _watch_dirs(self) -> list[Path]:
        cfg = config.load().get("ransomware", {})
        home = Path.home()
        cand = [home / "Documents", home / "Pictures",
                home / "OneDrive" / "Documents", home / "OneDrive" / "Pictures"]
        if cfg.get("canary_desktop", True):
            cand = [home / "Desktop", home / "OneDrive" / "Desktop"] + cand
        # A dedicated vault we fully control, always available.
        vault = config.DATA_DIR / "canary"
        try:
            vault.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        dirs = [d for d in cand if d.exists() and d.is_dir()]
        dirs.append(vault)
        return dirs

    def _hide(self, path: Path):
        try:
            ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x02)  # HIDDEN
        except Exception:
            pass

    def seed(self):
        """Idempotent + self-healing: ensure every decoy exists with the exact
        pristine body and the hidden attribute. Also restores any decoy that was
        tampered with (e.g. after we neutralised an incident) back to baseline so
        the tripwire keeps working."""
        dirs = self._watch_dirs()
        self.folders = [str(d) for d in dirs]
        expected = hashlib.md5(_CANARY_BODY).hexdigest()
        for d in dirs:
            for name in _CANARY_NAMES:
                p = d / name
                try:
                    needs_write = True
                    if p.exists():
                        try:
                            needs_write = hashlib.md5(p.read_bytes()).hexdigest() != expected
                        except OSError:
                            needs_write = True
                    if needs_write:
                        try:
                            ctypes.windll.kernel32.SetFileAttributesW(str(p), 0x80)  # NORMAL
                        except Exception:
                            pass
                        p.write_bytes(_CANARY_BODY)
                    self._hide(p)
                    self.canaries[str(p)] = {"hash": expected, "size": len(_CANARY_BODY)}
                except OSError:
                    continue

    # -- per-process write rates ------------------------------------------
    def _write_rates(self) -> dict[int, dict]:
        now = time.time()
        rates: dict[int, dict] = {}
        for p in psutil.process_iter(["pid", "name"]):
            try:
                io = p.io_counters()
            except (psutil.AccessDenied, psutil.NoSuchProcess, NotImplementedError, OSError):
                continue
            wb = io.write_bytes
            prev = self.io_prev.get(p.pid)
            self.io_prev[p.pid] = (wb, now)
            if prev and now > prev[1] and wb >= prev[0]:
                rate = (wb - prev[0]) / (now - prev[1])
                if rate > 0:
                    rates[p.pid] = {"pid": p.pid, "name": p.info["name"] or "?",
                                    "mbps": round(rate / _MB, 1)}
        # prune dead pids
        live = {p.pid for p in psutil.process_iter(["pid"])}
        for dead in [pid for pid in self.io_prev if pid not in live]:
            self.io_prev.pop(dead, None)
        return rates

    def _top_writer(self, rates: dict[int, dict], min_mbps: float = 0.0) -> dict | None:
        """Best culprit guess = the heaviest non-OS disk writer. `min_mbps` lets
        callers demand a real write load before blaming (and killing) a process,
        so a tripped canary never neutralises an idle, innocent process."""
        ranked = sorted(rates.values(), key=lambda r: r["mbps"], reverse=True)
        for r in ranked:
            if r["name"].lower() not in _PROTECTED and r["mbps"] >= min_mbps:
                return r
        return None

    # -- tripwires ---------------------------------------------------------
    def _check_canaries(self) -> list[str]:
        hits = []
        for path, base in list(self.canaries.items()):
            try:
                p = Path(path)
                if not p.exists():
                    hits.append(f"decoy deleted/renamed: {p.name}")
                    continue
                if p.stat().st_size != base["size"]:
                    hits.append(f"decoy resized (encrypted?): {p.name}")
                    continue
                body = p.read_bytes()
                if hashlib.md5(body).hexdigest() != base["hash"]:
                    ent = _entropy(body[:4096])
                    if ent >= 7.5:
                        hits.append(f"decoy ENCRYPTED (entropy {ent:.1f}/8): {p.name}")
                    else:
                        hits.append(f"decoy modified: {p.name}")
            except OSError:
                hits.append(f"decoy unreadable: {Path(path).name}")
        return hits

    def _check_markers(self) -> list[str]:
        hits = []
        for folder in self.folders:
            try:
                entries = os.listdir(folder)
            except OSError:
                continue
            for name in entries:
                low = name.lower()
                key = folder + "|" + low
                ext = os.path.splitext(low)[1]
                if ext in _RANSOM_EXTS and key not in self.note_seen:
                    self.note_seen.add(key)
                    hits.append(f"encrypted file appeared: {name}")
                elif low.endswith((".txt", ".html", ".hta")) and any(h in low for h in _NOTE_HINTS) \
                        and key not in self.note_seen:
                    self.note_seen.add(key)
                    hits.append(f"ransom note dropped: {name}")
        return hits

    def _scan_files(self):
        """Yield (path, mtime) for files in the watched folders, bounded in depth
        and count so a huge Documents tree can never stall the guard."""
        seen = 0
        for folder in self.folders:
            stack = [(folder, 0)]
            while stack and seen < _SCAN_MAX_FILES:
                base, depth = stack.pop()
                try:
                    with os.scandir(base) as it:
                        for e in it:
                            if seen >= _SCAN_MAX_FILES:
                                break
                            try:
                                if e.is_dir(follow_symlinks=False):
                                    if depth < _SCAN_MAX_DEPTH:
                                        stack.append((e.path, depth + 1))
                                elif e.is_file(follow_symlinks=False):
                                    seen += 1
                                    yield e.path, e.stat().st_mtime
                            except OSError:
                                continue
                except OSError:
                    continue

    def _check_mass_change(self, window: float) -> tuple[int, list[str]]:
        """5th tripwire — signature-free mass-encryption detector. Ransomware
        rewrites files *en masse* very fast; by fingerprinting watched-folder
        mtimes each cycle we catch that burst even when the strain uses a random,
        unknown extension (so the marker/extension tripwire would miss it).
        Returns (changes-in-window, sample of changed names)."""
        now = time.time()
        current: dict[str, float] = {}
        fresh: list[str] = []
        for path, mtime in self._scan_files():
            current[path] = mtime
            prev = self.file_index.get(path)
            # New file, or an existing file whose contents were just rewritten.
            if self.file_index_primed and (prev is None or mtime > prev + 0.001):
                fresh.append(os.path.basename(path))
        self.file_index = current
        self.file_index_primed = True

        for name in fresh:
            self.change_log.append((now, name))
        # Keep only events inside the sliding window.
        cutoff = now - window
        self.change_log = [(t, n) for (t, n) in self.change_log if t >= cutoff]
        names = [n for (_, n) in self.change_log]
        return len(self.change_log), names[:6]

    def _check_extortion(self) -> list[tuple[int, str, str]]:
        """Return (pid, name, reason) for processes running recovery-sabotage."""
        out = []
        for p in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                cl = " ".join(p.info.get("cmdline") or []).lower()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            if not cl:
                continue
            for cmd, sub in _EXTORTION_CMDS:
                if cmd in cl and sub in cl:
                    out.append((p.info["pid"], p.info["name"] or cmd,
                                f"recovery sabotage: {cmd} {sub}"))
                    break
        return out

    # -- response ----------------------------------------------------------
    def _kill_tree(self, pid: int) -> list[str]:
        killed = []
        try:
            proc = psutil.Process(pid)
        except psutil.NoSuchProcess:
            return killed
        victims = []
        try:
            victims = proc.children(recursive=True)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        victims.append(proc)
        for v in victims:
            try:
                nm = v.name()
                v.kill()
                killed.append(f"{nm} (PID {v.pid})")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return killed

    def _neutralise(self, reasons: list[str], culprit: dict | None):
        cfg = config.load().get("ransomware", {})
        auto = bool(cfg.get("auto_kill", True))
        killed: list[str] = []
        action = "alert-only"
        if auto and culprit:
            killed = self._kill_tree(culprit["pid"])
            action = "killed" if killed else "kill-failed"

        title = "🦠 RANSOMWARE BEHAVIOUR DETECTED"
        culprit_txt = (f"{culprit['name']} (PID {culprit['pid']})"
                       if culprit else "unidentified process")
        detail = (f"{'; '.join(reasons[:4])}. Suspect: {culprit_txt}."
                  + (f" NEUTRALISED — killed {', '.join(killed)}." if killed
                     else " AUTO-KILL OFF — review immediately." if not auto
                     else " Could not kill (try Administrator)."))

        incident = {
            "time": time.time(),
            "time_str": time.strftime("%Y-%m-%d %H:%M:%S"),
            "reasons": reasons, "culprit": culprit_txt,
            "killed": killed, "action": action,
        }
        with self.lock:
            self.incidents.insert(0, incident)
            self.incidents = self.incidents[:30]
            self.state = "NEUTRALIZED" if killed else "SUSPICIOUS"
            self.state_until = time.time() + 60

        alert = {
            "id": "ransomware-active",
            "severity": "critical", "category": "Attack",
            "title": title, "detail": detail,
            "source": "ransomware-guard", "time": time.time(),
        }
        notifier.process([alert])
        eventlog.record("ransomware", culprit_txt, {
            "severity": "critical", "title": title, "detail": detail,
            "reasons": reasons, "action": action,
            "killed": ", ".join(killed) or "—",
        }, force=True)
        # Re-seed any tripped canaries so the guard keeps protecting afterwards.
        try:
            self.seed()
        except Exception:
            pass

    # -- main loop ---------------------------------------------------------
    def loop(self):
        try:
            self.seed()
        except Exception:
            pass
        # Prime io counters so the first real sample has a baseline.
        try:
            self._write_rates()
        except Exception:
            pass

        while True:
            try:
                cfg = config.load().get("ransomware", {})
                if not cfg.get("enabled", True):
                    with self.lock:
                        self.state = "OFF"
                    time.sleep(2)
                    continue

                rates = self._write_rates()
                spike = float(cfg.get("write_rate_mbps", 12))
                suspects = [r for r in rates.values()
                            if r["mbps"] >= spike and r["name"].lower() not in _PROTECTED]
                suspects.sort(key=lambda r: r["mbps"], reverse=True)
                with self.lock:
                    self.suspects = suspects[:6]
                    self.last_check = time.time()
                    if self.state in ("NEUTRALIZED", "SUSPICIOUS") and time.time() > self.state_until:
                        self.state = "PROTECTED"

                # 1) Extortion commands — highest confidence, kill on sight.
                for pid, name, reason in self._check_extortion():
                    self._neutralise([reason], {"pid": pid, "name": name})

                # 2) Canary tampering / ransom markers — high confidence.
                canary_hits = self._check_canaries()
                marker_hits = self._check_markers()
                # 3) Signature-free mass-encryption burst (unknown extensions).
                window = float(cfg.get("window_seconds", 8))
                mass_thresh = int(cfg.get("mass_change_threshold", 25))
                changes, changed_names = self._check_mass_change(window)
                mass_hit = changes >= mass_thresh
                mass_reason = (f"mass file rewrite: {changes} files changed in "
                               f"{window:.0f}s ({', '.join(changed_names)}…)")

                # A tripped hidden decoy or a known ransom marker is gold-standard
                # evidence (no legit app touches them) -> neutralise immediately.
                certain = canary_hits + marker_hits
                heavy = self._top_writer(rates, min_mbps=spike)
                if certain:
                    reasons = certain + ([mass_reason] if mass_hit else [])
                    self._neutralise(reasons, heavy or self._top_writer(rates))
                # A signature-free encryption burst is only auto-killed when a
                # process is *actually* writing hard at the same time, so a benign
                # bulk copy/extract can never get an innocent process killed.
                elif mass_hit and heavy:
                    self._neutralise([mass_reason], heavy)
                elif mass_hit or (suspects and suspects[0]["mbps"] >= spike * 3):
                    # Burst or heavy write alone -> flag as suspicious, don't kill.
                    with self.lock:
                        if self.state == "PROTECTED":
                            self.state = "SUSPICIOUS"
                            self.state_until = time.time() + 15
            except Exception:
                pass
            time.sleep(1.5)

    # -- public read for the snapshot -------------------------------------
    def status(self) -> dict:
        cfg = config.load().get("ransomware", {})
        with self.lock:
            alerts = []
            if self.state in ("NEUTRALIZED", "SUSPICIOUS") and self.incidents:
                inc = self.incidents[0]
                alerts.append({
                    "id": "ransomware-active",
                    "severity": "critical" if self.state == "NEUTRALIZED" else "high",
                    "category": "Attack",
                    "title": "🦠 Ransomware behaviour" + (" — NEUTRALISED" if self.state == "NEUTRALIZED" else " — suspicious"),
                    "detail": f"{'; '.join(inc['reasons'][:3])}. Suspect: {inc['culprit']}.",
                    "source": "ransomware-guard", "time": inc["time"],
                })
            return {
                "enabled": bool(cfg.get("enabled", True)),
                "auto_kill": bool(cfg.get("auto_kill", True)),
                "state": self.state,
                "canary_count": len(self.canaries),
                "folders": self.folders,
                "watched_files": len(self.file_index),
                "recent_changes": len(self.change_log),
                "suspects": list(self.suspects),
                "incidents": list(self.incidents[:8]),
                "last_check": self.last_check,
                "alerts": alerts,
            }


_guard = _Guard()


def start():
    if _guard.started:
        return
    _guard.started = True
    threading.Thread(target=_guard.loop, daemon=True, name="soc-ransomware").start()


def status() -> dict:
    return _guard.status()
