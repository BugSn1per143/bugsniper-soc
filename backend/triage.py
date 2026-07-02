"""
triage.py
---------
The SIEM workflow layer that sits on top of the raw alert engine.

A real Security Operations Center does not just raise alerts — it *triages*
them: deciding which are TRUE POSITIVES (real, actionable threats), which are
FALSE POSITIVES / BENIGN (noise or expected activity), and which still need an
analyst's eyes. This module adds exactly that, in three parts:

  1. Auto-triage (`classify`)   — for every alert, a transparent rule-based
     verdict (true_positive / false_positive / benign / needs_review) with a
     confidence (0-100) and a plain-English reason. No black boxes: every
     verdict says why.

  2. Analyst disposition         — an analyst can confirm or override a verdict
     from the dashboard. Dispositions persist to data/dispositions.json and are
     re-applied to matching alerts on every poll, so a confirmed false positive
     stays labelled and stops adding noise (this is "alert tuning").

  3. Playbook documentation (`playbook`) — per-alert documentation: what the
     alert means, why it fired, the MITRE ATT&CK technique, how to investigate,
     how to respond, and the common benign causes. This is the runbook a SOC
     keeps for every detection rule.

Nothing here raises on failure — triage must never break the request path.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time

from .config import DATA_DIR

# Categories that represent an *active security threat* (mirrors
# alerts.THREAT_CATEGORIES). Everything else is posture/capacity/stability —
# real conditions, but not someone attacking us.
_THREAT_CATEGORIES = {"Attack", "Recon", "Intrusion", "Authentication"}

# Ports strongly associated with malware/backdoors/C2 — listening on one of
# these is far more than a posture issue.
_BACKDOOR_PORTS = {4444, 5555, 6667, 31337, 1337, 12345, 9001}

VERDICTS = ("true_positive", "false_positive", "benign", "needs_review")

DISPO_PATH = DATA_DIR / "dispositions.json"
_lock = threading.Lock()
_dispositions: dict[str, dict] = {}
_loaded = False


# ---------------------------------------------------------------------------
#  Analyst dispositions (persisted)
# ---------------------------------------------------------------------------
def _load_once():
    global _loaded
    if _loaded:
        return
    _loaded = True
    if not DISPO_PATH.exists():
        return
    try:
        data = json.loads(DISPO_PATH.read_text("utf-8"))
        if isinstance(data, dict):
            _dispositions.update(data)
    except (json.JSONDecodeError, OSError):
        pass


def _save():
    try:
        DISPO_PATH.write_text(json.dumps(_dispositions, indent=2), "utf-8")
    except OSError:
        pass


def set_disposition(alert_id: str, verdict: str, note: str = "",
                    title: str = "", by: str = "analyst") -> dict:
    """Drive an alert through its SIEM lifecycle: OPEN -> INVESTIGATING ->
    CLOSED. `verdict` is the analyst's action:
      • 'investigating'                 -> mark the alert as under investigation
      • true_positive/false_positive/
        benign/needs_review             -> close the alert with that resolution
      • '' / 'clear' / 'open' / 'reopen'-> reopen (remove the disposition)
    The resolution persists and is re-applied on every poll. Returns {ok, ...}."""
    if not alert_id:
        return {"ok": False, "error": "missing alert id"}
    with _lock:
        _load_once()
        if not verdict or verdict in ("clear", "open", "reopen"):
            _dispositions.pop(alert_id, None)
            _save()
            return {"ok": True, "cleared": True}
        now = time.time()
        prev = _dispositions.get(alert_id, {})
        if verdict == "investigating":
            rec = {
                "verdict": prev.get("verdict", ""),   # no resolution yet
                "status": "investigating",
            }
        elif verdict in VERDICTS:
            rec = {"verdict": verdict, "status": "closed"}
        else:
            return {"ok": False, "error": f"invalid verdict '{verdict}'"}
        rec.update({
            "note": (note or prev.get("note", ""))[:500],
            "title": title or prev.get("title", ""),
            "by": by,
            "time": now,
            "time_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        })
        _dispositions[alert_id] = rec
        _save()
        return {"ok": True, "disposition": rec}


def get_disposition(alert_id: str) -> dict | None:
    with _lock:
        _load_once()
        d = _dispositions.get(alert_id)
        return dict(d) if d else None


# ---------------------------------------------------------------------------
#  Auto-triage
# ---------------------------------------------------------------------------
def _is_private_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False


def _confidence_floor(sev: str) -> int:
    return {"critical": 90, "high": 78, "medium": 55, "low": 40, "info": 30}.get(sev, 40)


def classify(alert: dict) -> dict:
    """Return {'verdict','confidence','reason'} for one alert — a transparent,
    rule-based first-pass triage the analyst can then confirm or override."""
    cat = alert.get("category", "")
    sev = alert.get("severity", "low")
    title = (alert.get("title") or "").lower()
    detail = (alert.get("detail") or "").lower()
    source = alert.get("source") or ""
    blob = f"{title} {detail}"

    # --- Non-threat categories: real conditions, but not an attack ----------
    if cat in ("Performance", "Storage", "System Stability", "Network", "Attack Surface"):
        if cat == "Attack Surface" and any(str(p) in blob for p in _BACKDOOR_PORTS):
            return {"verdict": "needs_review", "confidence": 70,
                    "reason": "A backdoor/C2-associated port is listening — verify the owning process is legitimate."}
        label = {
            "Performance": "Capacity/health finding (CPU/RAM load), not an attack.",
            "Storage": "Storage-capacity finding, not an attack.",
            "System Stability": "Host-stability/crash event, not a security attack.",
            "Network": "Traffic-volume observation; benign unless paired with an attack signal.",
            "Attack Surface": "Posture/hardening finding (an exposed service), not an active attack.",
        }[cat]
        return {"verdict": "benign", "confidence": 72, "reason": label}

    # --- Detector attacks/recon (source is usually an IP) -------------------
    if cat in ("Attack", "Recon"):
        if _is_private_ip(source):
            return {"verdict": "false_positive", "confidence": 80,
                    "reason": "Source is a private/LAN address — almost always your own device, a scanner or a network appliance, not an internet attacker."}
        if cat == "Attack" and sev in ("critical", "high"):
            return {"verdict": "true_positive", "confidence": _confidence_floor(sev),
                    "reason": "External source showing a clear attack pattern (brute force / scan / flood / sensitive-service access)."}
        if cat == "Recon":
            return {"verdict": "needs_review", "confidence": 50,
                    "reason": "Light external probing — could be internet background noise or an early-stage scan. Watch for escalation."}
        return {"verdict": "needs_review", "confidence": 55,
                "reason": "External source flagged; confirm the activity is unsolicited."}

    # --- Authentication ----------------------------------------------------
    if cat == "Authentication":
        if "brute" in blob or sev in ("critical", "high"):
            return {"verdict": "true_positive", "confidence": _confidence_floor(sev),
                    "reason": "A burst of failed logons — consistent with a password-guessing / brute-force attempt."}
        return {"verdict": "needs_review", "confidence": 45,
                "reason": "A small number of failed logons — often a mistyped password, but confirm it wasn't an early probe."}

    # --- Intrusion (process/connection heuristics) -------------------------
    if cat == "Intrusion":
        # Strong signals — confirmed-style true positives.
        if "outbound to risky port" in title:
            return {"verdict": "true_positive", "confidence": 80,
                    "reason": "A local process is talking outbound to a port associated with C2/backdoors — investigate the process."}
        if "masquerading" in title:
            return {"verdict": "true_positive", "confidence": 88,
                    "reason": "A process is using a trusted system name from the wrong folder — a strong impersonation/malware signal."}
        if "beaconing" in title or "network activity from temp" in title or "possible c2" in detail:
            return {"verdict": "true_positive", "confidence": 82,
                    "reason": "A hidden/temp-folder binary is holding a live external connection — classic C2/dropper behaviour."}
        if "\\temp\\" in detail or "\\$recycle.bin\\" in detail or "\\appdata\\local\\temp\\" in detail:
            return {"verdict": "true_positive", "confidence": 68,
                    "reason": "Executable running from a temp/recycle path — a very common malware staging location."}
        # A critical behaviour finding always implies the strongest signal
        # (e.g. encoded PowerShell WITH network egress) — treat as true positive.
        if sev == "critical":
            return {"verdict": "true_positive", "confidence": 90,
                    "reason": "Critical-confidence behaviour detection — observed malicious activity with network/impact."}
        # Ambiguous behaviour signals (lineage, lone LOLBin, Downloads) are real
        # but commonly benign — surface for REVIEW so they don't auto-inflate the
        # threat gauge (e.g. a browser legitimately spawning cmd.exe).
        if "lineage" in title:
            return {"verdict": "needs_review", "confidence": 50,
                    "reason": "A document/browser spawned a shell. This is the macro/exploit foothold pattern, but browsers and apps also do it benignly — confirm the command line before treating it as an attack."}
        if "fileless" in title or "lolbin" in title:
            return {"verdict": "needs_review", "confidence": 55,
                    "reason": "A scripting/LOLBin tool ran with a suspicious flag. Confirm whether the command line is malicious or a legitimate admin/script task."}
        if "\\downloads\\" in detail:
            return {"verdict": "needs_review", "confidence": 55,
                    "reason": "Process running from Downloads — could be a freshly-installed legitimate app or a dropped payload. Verify the publisher."}
        return {"verdict": "needs_review", "confidence": 50,
                "reason": "Behaviour-based detection fired — analyst confirmation recommended before escalation."}

    return {"verdict": "needs_review", "confidence": 40,
            "reason": "No automatic rule matched — analyst review recommended."}


# ---------------------------------------------------------------------------
#  Playbook / documentation knowledge base
# ---------------------------------------------------------------------------
# Keyed first by a title keyword, then by category. Each entry documents the
# alert the way a SOC runbook would. Keep these factual and actionable.
_PLAYBOOKS: list[tuple] = [
    ("brute-force", {
        "mitre": "T1110 — Brute Force",
        "summary": "Repeated failed Windows logons from a source, consistent with password guessing.",
        "why": "The number of failed logon events crossed the brute-force threshold within the detection window.",
        "investigate": [
            "Check the Authentication panel for the targeted account(s) and source IP.",
            "Confirm the source is external and unexpected (not your own remote session).",
            "Look for a following SUCCESSFUL logon — that would indicate compromise.",
        ],
        "respond": [
            "Block the source IP in the firewall (manual or enable auto-block).",
            "Force a password reset on any targeted account; enable MFA / account lockout.",
            "Disable RDP/SMB exposure to the internet if not required.",
        ],
        "false_positives": [
            "A user repeatedly mistyping their own password.",
            "A stale service/scheduled task using old credentials.",
        ],
    }),
    ("outbound to risky port", {
        "mitre": "T1571 — Non-Standard Port / C2",
        "summary": "A local process initiated an outbound connection to a port tied to backdoors or C2.",
        "why": "An established outbound connection used a remote port on the suspicious-ports list.",
        "investigate": [
            "Identify the owning process and its on-disk path.",
            "Check whether the remote IP is known-bad (threat intel / map).",
            "Review parent process and command line for signs of injection.",
        ],
        "respond": [
            "Kill the process and quarantine the binary.",
            "Block the remote IP; capture the binary for analysis.",
        ],
        "false_positives": [
            "Legitimate software using an unusual port (some games/dev tools).",
        ],
    }),
    ("unusual path", {
        "mitre": "T1036 — Masquerading / Staging",
        "summary": "A process is executing from Temp, Downloads, Public or the Recycle Bin.",
        "why": "The executable's path matched a folder malware commonly stages from.",
        "investigate": [
            "Verify the file's digital signature and publisher.",
            "Check how it was launched (parent process, scheduled task, startup).",
        ],
        "respond": [
            "If unsigned/unknown, kill the process and remove the binary.",
            "Scan the host; review persistence (Run keys, scheduled tasks).",
        ],
        "false_positives": [
            "Installers and portable apps legitimately run from Downloads/Temp.",
        ],
    }),
    ("risky service listening", {
        "mitre": "T1021 — Remote Services (exposure)",
        "summary": "A sensitive service (RDP/SMB/Telnet/VNC…) is listening and reachable.",
        "why": "A listening port matched the risky-service list; severity rises if bound to all interfaces.",
        "investigate": [
            "Confirm the service is intentional and the owning process is legitimate.",
            "Check whether it is exposed to the internet or only the LAN.",
        ],
        "respond": [
            "Restrict the service to the LAN or close the port if unused.",
            "Put RDP/SMB behind a VPN; enforce strong auth.",
        ],
        "false_positives": [
            "Intended remote-admin services on a trusted network.",
        ],
    }),
    ("many external connections", {
        "mitre": "T1071 — Application Layer Protocol (beaconing hint)",
        "summary": "An unusually high number of connections to public IPs.",
        "why": "The external-connection count crossed the warning threshold.",
        "investigate": [
            "Use the Live Traffic Monitor to find the top talkers and owning processes.",
            "Look for regular-interval beaconing to a single destination.",
        ],
        "respond": [
            "If a single process is responsible and unexpected, kill and investigate it.",
        ],
        "false_positives": [
            "Browsers, sync clients, updaters and P2P apps open many connections.",
        ],
    }),
    ("cpu", {
        "mitre": "—",
        "summary": "Sustained high CPU utilisation.",
        "why": "CPU stayed above the alert threshold.",
        "investigate": ["Check Top Processes for the offender.",
                        "Rule out a crypto-miner if the process is unfamiliar."],
        "respond": ["Throttle or kill the runaway process if illegitimate."],
        "false_positives": ["Legitimate heavy workloads (builds, encoding, games)."],
    }),
    ("memory", {
        "mitre": "—",
        "summary": "High RAM pressure that can destabilise the host.",
        "why": "Memory usage crossed the alert threshold.",
        "investigate": ["Check System Diagnostics for a memory leak suspect."],
        "respond": ["Restart the leaking process; add RAM if chronic."],
        "false_positives": ["Large but legitimate in-memory workloads."],
    }),
    ("disk", {
        "mitre": "—",
        "summary": "A disk is nearly full.",
        "why": "Disk usage crossed the alert threshold.",
        "investigate": ["Identify large/old files and logs."],
        "respond": ["Free space or expand the volume."],
        "false_positives": ["Expected on a deliberately near-full archive disk."],
    }),
]

# Category-level fallbacks when no title keyword matches.
_PLAYBOOK_BY_CAT = {
    "Attack": {
        "mitre": "TA0001/TA0008 — Initial Access / Lateral Movement",
        "summary": "An external source is exhibiting an active attack pattern (brute force, service scan, connection flood or sensitive-service access).",
        "why": "The stateful detector correlated this source's behaviour across snapshots and it crossed an attack threshold.",
        "investigate": [
            "Open the Detected Attackers table for this IP: reasons, geolocation and targeted services.",
            "Cross-check the Incident Log for prior activity from the same source.",
        ],
        "respond": [
            "Block the source IP (manual, or enable auto-block).",
            "Harden / close the targeted services.",
        ],
        "false_positives": [
            "An internal vulnerability scanner or monitoring system.",
            "Your own remote-admin session from a dynamic IP.",
        ],
    },
    "Recon": {
        "mitre": "T1595 — Active Scanning",
        "summary": "An external source is lightly probing your exposed services.",
        "why": "The source touched one or more of your listening services — below full-attack thresholds.",
        "investigate": [
            "Watch whether the probing escalates into a full scan or brute force.",
            "Confirm none of the probed services should be internet-exposed.",
        ],
        "respond": [
            "Reduce attack surface; consider blocking if it persists.",
        ],
        "false_positives": [
            "Internet-wide background scanning that touches every public host.",
        ],
    },
    "Authentication": {
        "mitre": "T1110 — Brute Force",
        "summary": "Failed Windows logon activity.",
        "why": "Failed-logon events were recorded in the Security log.",
        "investigate": ["Review the Authentication panel for accounts and sources."],
        "respond": ["Block the source and reset credentials if the count is high."],
        "false_positives": ["A mistyped password or a stale stored credential."],
    },
    "Intrusion": {
        "mitre": "T1059 — Execution / host intrusion",
        "summary": "Host-level behaviour consistent with an intrusion (suspicious process or connection).",
        "why": "A process location or connection matched an intrusion heuristic.",
        "investigate": ["Verify the process signature, path and parent."],
        "respond": ["Kill and quarantine if illegitimate; scan the host."],
        "false_positives": ["Legitimate software in an unusual location."],
    },
    "Attack Surface": {
        "mitre": "T1021 — Remote Services (exposure)",
        "summary": "An exposed/sensitive service increases your attack surface.",
        "why": "A risky service is listening.",
        "investigate": ["Confirm the service is intended and correctly scoped."],
        "respond": ["Close or restrict the service."],
        "false_positives": ["Intended services on a trusted network."],
    },
    "Performance": _PLAYBOOKS[5][1],
    "Storage": _PLAYBOOKS[7][1],
    "Network": _PLAYBOOKS[4][1],
    "System Stability": {
        "mitre": "—",
        "summary": "The host itself reported a crash, hang, BSOD or service failure.",
        "why": "A stability-related Windows event was logged recently.",
        "investigate": ["Review the System Health panel and the related event source."],
        "respond": ["Update/repair the faulting component; check drivers."],
        "false_positives": ["A one-off crash after an update — monitor for recurrence."],
    },
}

_GENERIC_PLAYBOOK = {
    "mitre": "—",
    "summary": "A security/operational condition was detected.",
    "why": "An alert rule matched the current snapshot.",
    "investigate": ["Review the alert detail and the related panel."],
    "respond": ["Act according to your incident-response policy."],
    "false_positives": ["Expected activity that resembles the alert pattern."],
}


def playbook(alert: dict) -> dict:
    """Return the documentation/runbook for an alert: what it is, the MITRE
    technique, how to investigate, how to respond and the common benign causes."""
    title = (alert.get("title") or "").lower()
    for needle, doc in _PLAYBOOKS:
        if needle in title:
            return doc
    return _PLAYBOOK_BY_CAT.get(alert.get("category", ""), _GENERIC_PLAYBOOK)


# ---------------------------------------------------------------------------
#  Enrichment + summary (what the dashboard consumes)
# ---------------------------------------------------------------------------
def apply_verdicts(alerts: list) -> list:
    """Lightweight pass used for scoring: set each alert's effective `verdict`
    (analyst resolution if the alert is closed, else the auto verdict) without
    attaching the heavier reason/playbook. Mutates and returns the list."""
    with _lock:
        _load_once()
        dispo = dict(_dispositions)
    for a in alerts:
        d = dispo.get(a.get("id"))
        if d and d.get("verdict"):
            a["verdict"] = d["verdict"]
        else:
            a["verdict"] = classify(a)["verdict"]
    return alerts


def enrich(alerts: list) -> list:
    """Full enrichment for the dashboard: automatic verdict + confidence +
    reason, the analyst disposition + lifecycle status (open/investigating/
    closed), and the playbook. Mutates and returns the same list."""
    with _lock:
        _load_once()
        dispo = dict(_dispositions)
    for a in alerts:
        auto = classify(a)
        a["auto_verdict"] = auto["verdict"]
        a["confidence"] = auto["confidence"]
        a["triage_reason"] = auto["reason"]
        d = dispo.get(a.get("id"))
        if d:
            a["status"] = d.get("status", "closed")
            a["disposition"] = d.get("verdict", "")
            a["disposition_note"] = d.get("note", "")
            a["disposition_by"] = d.get("by", "analyst")
            a["disposition_time"] = d.get("time_str", "")
            # Effective verdict: analyst resolution wins; while only
            # investigating (no resolution yet) fall back to the auto verdict.
            a["verdict"] = d.get("verdict") or auto["verdict"]
        else:
            a["status"] = "open"
            a["disposition"] = ""
            a["verdict"] = auto["verdict"]
        a["doc"] = playbook(a)
    return alerts


def summary(alerts: list) -> dict:
    """Roll the enriched alerts into triage KPIs for the dashboard: lifecycle
    counts (open/investigating/closed) and a precision figure (true positives /
    resolved-as-decided alerts)."""
    counts = {v: 0 for v in VERDICTS}
    lifecycle = {"open": 0, "investigating": 0, "closed": 0}
    tp = fp = 0
    for a in alerts:
        counts[a.get("verdict", "needs_review")] = counts.get(a.get("verdict", "needs_review"), 0) + 1
        st = a.get("status", "open")
        lifecycle[st] = lifecycle.get(st, 0) + 1
        if st == "closed":
            if a.get("disposition") == "true_positive":
                tp += 1
            elif a.get("disposition") == "false_positive":
                fp += 1
    decided = tp + fp
    precision = round(100 * tp / decided) if decided else None
    return {
        "true_positive": counts["true_positive"],
        "false_positive": counts["false_positive"],
        "benign": counts["benign"],
        "needs_review": counts["needs_review"],
        "open": lifecycle["open"],
        "investigating": lifecycle["investigating"],
        "closed": lifecycle["closed"],
        "total": len(alerts),
        "precision": precision,
    }
