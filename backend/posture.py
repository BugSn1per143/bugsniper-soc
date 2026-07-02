"""
posture.py
----------
Security-posture / hardening score for BugSniper SOC.

Enterprise SOCs don't only watch for live attacks — they continuously grade how
*defensible* the endpoint is. This module turns the current state (firewall,
endpoint protection, exposed services, active-response readiness, live threat)
into a transparent checklist and an A–F hardening grade.

Pure function over already-collected data — does no I/O, never raises.
"""

from __future__ import annotations

from . import alerts

_POINTS = {"good": 2, "warn": 1, "bad": 0}


def _exposed_risky_ports(listening: list) -> list:
    out = []
    for p in listening or []:
        if p.get("port") in alerts.SUSPICIOUS_PORTS and p.get("address") in ("0.0.0.0", "::"):
            out.append(p["port"])
    return sorted(set(out))


def compute(defender: dict, fw: dict, listening: list, threat: dict,
            is_admin: bool, cfg: dict, security: dict) -> dict:
    checks = []

    # 1. Windows Firewall enabled on all profiles
    if fw.get("available"):
        if fw.get("all_on"):
            checks.append(("Windows Firewall", "good", "Enabled on all profiles."))
        else:
            off = ", ".join(p["name"] for p in fw.get("profiles", []) if not p["enabled"]) or "some"
            checks.append(("Windows Firewall", "bad", f"Disabled on: {off}."))
    else:
        checks.append(("Windows Firewall", "warn", "Status unavailable."))

    # 2. Endpoint protection (real-time AV)
    if defender.get("available"):
        if defender.get("realtime"):
            checks.append(("Real-time protection", "good", "Antivirus real-time protection active."))
        else:
            checks.append(("Real-time protection", "bad", "Real-time protection is OFF."))
        # 3. Signature freshness
        age = defender.get("sig_age_days")
        if isinstance(age, (int, float)):
            if age <= 2:
                checks.append(("AV signatures", "good", f"Updated {int(age)} day(s) ago."))
            elif age <= 7:
                checks.append(("AV signatures", "warn", f"{int(age)} days old — update soon."))
            else:
                checks.append(("AV signatures", "bad", f"{int(age)} days old — stale."))
    else:
        checks.append(("Endpoint protection", "warn", defender.get("note", "Defender not detected.")))

    # 4. Exposed risky services
    exposed = _exposed_risky_ports(listening)
    if not exposed:
        checks.append(("Exposed services", "good", "No risky ports open to all interfaces."))
    elif len(exposed) <= 1:
        checks.append(("Exposed services", "warn", f"Port {exposed[0]} exposed to the network."))
    else:
        checks.append(("Exposed services", "bad",
                       f"{len(exposed)} risky ports exposed: {', '.join(map(str, exposed))}."))

    # 5. Active-response readiness
    if is_admin and cfg.get("auto_block"):
        checks.append(("Active response", "good", "Auto-block armed (admin)."))
    elif is_admin:
        checks.append(("Active response", "warn", "Admin OK, but auto-block is off."))
    else:
        checks.append(("Active response", "warn", "Not elevated — blocking limited."))

    # 6. Tamper protection (bonus, only when known)
    if defender.get("available") and defender.get("tamper") is not None:
        if defender.get("tamper"):
            checks.append(("Tamper protection", "good", "Defender tamper protection on."))
        else:
            checks.append(("Tamper protection", "warn", "Tamper protection off."))

    # 7. Live threat state
    level = (threat or {}).get("level", "SECURE")
    if level in ("SECURE", "GUARDED"):
        checks.append(("Live threat", "good", f"No active attack ({level})."))
    elif level == "ELEVATED":
        checks.append(("Live threat", "warn", "Elevated — suspicious activity in progress."))
    else:
        checks.append(("Live threat", "bad", f"{level} — active attack underway."))

    # 8. Failed-logon pressure
    if security.get("available"):
        failed = security.get("failed_logins", 0)
        if failed >= 4:
            checks.append(("Logon integrity", "bad", f"{failed} failed logons recently."))
        elif failed >= 1:
            checks.append(("Logon integrity", "warn", f"{failed} failed logon(s)."))
        else:
            checks.append(("Logon integrity", "good", "No failed logons."))

    got = sum(_POINTS[s] for _, s, _ in checks)
    total = 2 * len(checks) if checks else 1
    score = round(got / total * 100)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "checks": [{"name": n, "status": s, "detail": d} for n, s, d in checks],
        "passed": sum(1 for _, s, _ in checks if s == "good"),
        "total": len(checks),
    }
