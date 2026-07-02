# BugSniper SOC

A self-hosted **Security Operations Center** dashboard that monitors *your own
Windows machine* in real time — built with a Python (FastAPI) backend and a
dark / aqua web dashboard. *by ebugsniper · bugsniper.com*

> Enterprise-style endpoint SOC: live telemetry, an **attack-driven** threat
> gauge that stays at 0 until something hostile actually happens, stateful
> attack detection with a live world map, automatic firewall response, a
> persistent incident log, and inside-the-host stability monitoring.

![BugSniper SOC dashboard](preview.png)

> *The monitoring page: a live threat radar with the score in its centre. It
> reads **0 / SECURE** on a healthy machine — the "Active threats by severity"
> legend counts only real attacks, so it agrees with the gauge instead of
> inflating it with routine posture findings.*

## Enterprise capabilities
- **SIEM alert queue with full triage lifecycle** — alerts land in a central
  **queue/channel** (not pop-ups), each with full details. An analyst works each
  one through **Open → Investigating → Closed**, expanding an investigation
  drawer to see the evidence and playbook before resolving it. Filter the queue
  by Active / Open / Investigating / Closed / All.
- **Auto triage (true vs false positive)** — every alert is auto-triaged into
  **True Positive / False Positive / Benign / Needs Review** with a confidence
  score and a plain-English reason. The analyst's resolution **persists** and is
  re-applied on every poll, so a confirmed false positive stays tuned out (alert
  tuning). A triage KPI strip shows the live **detection precision**.
- **Attack-driven, triage-weighted threat gauge** — the gauge stays at/near
  **0** on a normal machine and only climbs for *real* threats: benign /
  false-positive findings contribute nothing, so a browser spawning a shell no
  longer inflates it, while malware, ransomware, a scan or a brute-force drive it
  high in proportion to severity.
- **Per-alert playbook / documentation** — each alert ships with the SOC
  runbook a real analyst follows: what it means, why it fired, the **MITRE
  ATT&CK** technique, how to investigate, how to respond, and the common benign
  causes — shown in the investigation drawer.
- **Unified Event Explorer** — one searchable place to check *everything*:
  attacks, scans, blocks, Windows logon events and host-stability faults, merged
  into a single filterable, full-text-searchable log channel.
- **Endpoint protection panel** — live Windows Defender posture (real-time
  protection, AV engine, tamper protection, signature & scan ages).
- **Behavioural ransomware shield (auto-kill)** — catches ransomware by how it
  *behaves*, not by a signature, so it can stop a brand-new strain mid-encryption
  — and faster than an AV scan. Hidden **decoy/canary files** seeded on your
  Desktop/Documents/Pictures act as tripwires, backed by per-process **disk
  write-storm** detection, **recovery-sabotage** blocking (`vssadmin`/`wbadmin`/
  `bcdedit`), and ransom-note/extension spotting. On a confirmed hit it **kills
  the encrypting process itself** and logs the incident. A fifth,
  **signature-free "mass-rewrite" tripwire** fingerprints watched-folder files
  and fires when many are rewritten inside a short window — catching a brand-new
  strain that uses a random, unknown extension — while only auto-killing when a
  process is genuinely writing hard, so a benign bulk copy can't get an innocent
  process killed. Recovery-sabotage coverage now also spots PowerShell shadow-
  copy wipes, `Disable-ComputerRestore`, backup/AV-service kills and
  `fsutil usn deletejournal`.
- **Behaviour EDR for hidden/fileless threats** — watches running processes for
  encoded/hidden PowerShell, LOLBins (`mshta`, `rundll32`, `certutil`…),
  document-spawned shells, masquerading system processes and C2 beaconing —
  mapped to MITRE ATT&CK, auto-killing the worst, often before any scan flags it.
- **Silent-killer diagnostics** — surfaces the quiet causes of a slow/dying
  machine as a ranked root-cause sequence: memory leaks, RAM exhaustion/disk
  thrashing, disk overload, runaway background CPU, handle leaks, startup bloat —
  each with the symptom you *feel* and how to fix it.
- **Attack-driven threat score** — 0 on a clean machine; a light port-probe
  nudges it a few points, a real attack drives it high. Capacity (CPU/disk) and
  posture (open ports) are shown but never inflate the gauge.
- **Real attacker intel** — every attacker/scanner is geolocated (country, city,
  ISP) with an OS guess from ICMP TTL, plotted live on a world map.
- **Automatic response** — the SOC can block attackers in Windows Firewall by
  itself (toggle in Settings; admin-only; never touches private/LAN IPs).
- **Persistent incident log** — who attacked, from where, on what, and what the
  SOC did, written to `data/threat_log.jsonl` so it survives restarts.
- **Live traffic / packet-flow monitor** — packets-in/out per second, inbound vs
  outbound flows, and top external talkers.
- **Inside-the-host monitoring** — watches the Application/System event logs for
  crashes, BSODs, unexpected shutdowns and service failures (no admin needed).

![theme](https://img.shields.io/badge/theme-dark%20%2B%20aqua-1fe5d0) ![python](https://img.shields.io/badge/python-3.11-blue)

---

## What it monitors (all real data from this PC)

| Panel | Source |
|-------|--------|
| **Threat Level** gauge | aggregated score from the alert engine |
| **System Vitals** | CPU, memory, every disk (`psutil`) |
| **Live Performance / Network** charts | rolling CPU/MEM + up/down throughput |
| **Active Alerts** | heuristic detection engine (see below) |
| **Network Connections** | every TCP/UDP socket + owning process, external IPs flagged |
| **Top Processes** | live CPU / memory ranking, suspicious paths flagged |
| **Authentication** | Windows logon / **failed-logon** events (needs Admin) |
| **Attack Surface** | all listening ports + the process behind each |

## Detection engine (`backend/alerts.py`)

Transparent, rule-based alerts with severity (critical → info):

- CPU / memory / disk saturation
- Risky **listening ports** (RDP, SMB, Telnet, VNC, known backdoor ports…)
- Outbound connections to risky remote ports
- Lots of external connections (beaconing / exfiltration hint)
- Processes running from `Temp` / `Downloads` / `Recycle Bin`
- **Brute-force detection** from repeated failed Windows logons

Each alert is rolled into a 0–100 **threat score** and a level:
`SECURE → GUARDED → ELEVATED → HIGH → CRITICAL`.

## Triage & documentation engine (`backend/triage.py`)

The workflow layer a real SOC runs on top of raw alerts:

- **Auto-triage** — a transparent, rule-based verdict for every alert
  (`true_positive` / `false_positive` / `benign` / `needs_review`) with a
  confidence (0–100) and the reason it reached that verdict (e.g. a private/LAN
  source IP is auto-marked a false positive; a brute-force burst from an external
  IP is a true positive).
- **Analyst disposition** — confirm or override any verdict from the dashboard
  (TP / FP / Benign). Dispositions are saved to `data/dispositions.json` and
  re-applied every poll, so tuned-out noise stays tuned out.
- **Playbook knowledge base** — per-alert documentation: summary, MITRE ATT&CK
  technique, investigation steps, response steps and common false-positive
  causes, shown inline under each alert.
- **Triage KPIs** — live lifecycle counts (Open / Investigating / Closed) and a
  **precision** figure (confirmed true positives ÷ closed-as-decided alerts).
- **Triage-weighted threat score** — `alerts.threat_score` scales each alert's
  contribution by its verdict (`VERDICT_FACTOR`): true positive ×1.0, needs
  review ×0.25, benign / false positive ×0. This is what keeps the main gauge
  near zero until a real attack is detected.

---

## Run it

### Easiest (Windows)
Double-click **`run.bat`** (first run creates a venv + installs deps).
For full visibility (logon events), right-click → **Run as administrator**.

### Manual
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python run.py
```
Then open <http://127.0.0.1:8800> (the launcher opens it automatically).

---

## Structure
```
SOC/
├─ backend/
│  ├─ main.py         FastAPI app + rolling history
│  ├─ collectors.py   real data collection (psutil + Windows event log)
│  ├─ alerts.py       heuristic threat-detection engine
│  └─ triage.py       TP/FP auto-triage + analyst disposition + playbook docs
├─ frontend/
│  ├─ index.html      dashboard layout
│  ├─ style.css       dark + aqua theme
│  └─ app.js          polling + charts + rendering
├─ run.py / run.bat   launchers
└─ requirements.txt
```

## Notes
- Without Administrator rights the dashboard still works; the **Authentication**
  panel and some process/port details will be limited (Windows protects the
  Security log and other processes' info).
- Everything runs **locally** — no data leaves your machine, no external APIs.
