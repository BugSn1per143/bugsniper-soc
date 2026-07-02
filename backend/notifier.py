"""
notifier.py
-----------
Outbound notifications for high-severity events:
  - Email via SMTP (configured in Settings; Gmail needs an App Password)
  - An in-memory feed the dashboard polls to show toast pop-ups

De-duplicates so the same alert isn't emailed repeatedly, and sends email in a
background thread so the API never blocks on SMTP.
"""

from __future__ import annotations

import smtplib
import ssl
import threading
import time
from collections import deque
from email.mime.text import MIMEText

from . import config

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# Recent notifications for the browser to pick up (toast feed).
_feed = deque(maxlen=50)
_emailed: dict[str, float] = {}     # alert id -> last emailed ts
_EMAIL_COOLDOWN = 1800              # don't re-email same alert within 30 min
_lock = threading.Lock()


def feed(after: float = 0.0) -> list[dict]:
    with _lock:
        return [n for n in _feed if n["ts"] > after]


def _push_feed(alert: dict):
    with _lock:
        _feed.append({
            "id": alert["id"], "severity": alert["severity"],
            "title": alert["title"], "detail": alert["detail"],
            "ts": time.time(),
        })


def _send_email(cfg: dict, subject: str, body: str) -> tuple[bool, str]:
    em = cfg["email"]
    if not all([em.get("smtp_host"), em.get("from_addr"), em.get("to_addr")]):
        return False, "Email not fully configured."
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = em["from_addr"]
    msg["To"] = em["to_addr"]
    try:
        ctx = ssl.create_default_context()
        with smtplib.SMTP(em["smtp_host"], int(em["smtp_port"]), timeout=15) as s:
            s.ehlo()
            try:
                s.starttls(context=ctx)
                s.ehlo()
            except smtplib.SMTPException:
                pass  # server without STARTTLS
            if em.get("username"):
                s.login(em["username"], em["password"])
            s.send_message(msg)
        return True, "sent"
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def send_test() -> dict:
    cfg = config.load()
    ok, info = _send_email(
        cfg, "BugSniper SOC — test alert",
        "This is a test notification from your BugSniper SOC dashboard.\n"
        "If you received this, email alerts are configured correctly.")
    return {"ok": ok, "message": info}


def process(alerts: list[dict]):
    """Push qualifying alerts to the toast feed and email (background)."""
    cfg = config.load()
    em = cfg["email"]
    min_rank = _SEV_RANK.get(em.get("min_severity", "high"), 3)
    now = time.time()

    to_email = []
    for a in alerts:
        rank = _SEV_RANK.get(a["severity"], 0)
        if rank < _SEV_RANK["high"]:
            continue  # toasts only for high+ to avoid noise
        _push_feed(a)
        if em.get("enabled") and rank >= min_rank:
            last = _emailed.get(a["id"], 0)
            if now - last > _EMAIL_COOLDOWN:
                _emailed[a["id"]] = now
                to_email.append(a)

    if to_email:
        threading.Thread(target=_email_batch, args=(cfg, to_email), daemon=True).start()


def _email_batch(cfg: dict, alerts: list[dict]):
    lines = [f"[{a['severity'].upper()}] {a['title']}\n    {a['detail']}"
             for a in alerts]
    body = ("BugSniper SOC detected the following security event(s):\n\n"
            + "\n\n".join(lines)
            + f"\n\nTime: {time.strftime('%Y-%m-%d %H:%M:%S')}\n— BugSniper SOC")
    subject = f"BugSniper SOC ALERT — {alerts[0]['title']}"
    if len(alerts) > 1:
        subject += f" (+{len(alerts)-1} more)"
    _send_email(cfg, subject, body)
