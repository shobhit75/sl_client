"""Mail automation engine: encryption, recurrence, SMTP delivery and the scheduler.

Ported from the standalone Gmail reminder app. Bodies are plain text; the HTML part is
generated with escaping. Delivery is at-least-once: if the process dies after Gmail accepts a
message but before the row is updated, the row is re-claimed after LOCK_TIMEOUT and re-sent.
"""
from __future__ import annotations

import base64
import binascii
import calendar
import html
import json
import os
import re
import smtplib
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Callable, Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import db
from db import new_id, tx

RECURRENCES = ("none", "daily", "weekly", "monthly", "yearly")
LOCK_TIMEOUT = timedelta(minutes=10)
_UTC = timezone.utc


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
_key: bytes | None = None
_max_attempts = 5


def parse_key(raw: str) -> bytes:
    """Accept 64 hex characters or base64 that decodes to exactly 32 bytes."""
    value = raw.strip()
    try:
        key = bytes.fromhex(value) if re.fullmatch(r"[0-9a-fA-F]{64}", value) else base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        key = b""
    if len(key) != 32:
        raise ValueError("MAIL_ENCRYPTION_KEY must be 32 bytes (64 hex characters or base64).")
    return key


def configure(key: str | None, max_attempts: int | None = None) -> None:
    """Set the encryption key (from env/secrets) and retry limit. Passing no key disables the feature."""
    global _key, _max_attempts
    _key = parse_key(key) if key else None
    if max_attempts is not None:
        _max_attempts = max(1, min(10, int(max_attempts)))


def is_configured() -> bool:
    return _key is not None


def _require_key() -> bytes:
    if _key is None:
        raise RuntimeError("Mail encryption key is not configured on the server.")
    return _key


def encrypt_secret(plaintext: str, key: bytes | None = None) -> str:
    key = key or _require_key()
    iv = os.urandom(12)
    sealed = AESGCM(key).encrypt(iv, plaintext.encode(), None)  # ciphertext || 16-byte tag
    return ":".join(["v1", base64.b64encode(iv).decode(), base64.b64encode(sealed).decode()])


def decrypt_secret(envelope: str, key: bytes | None = None) -> str:
    key = key or _require_key()
    parts = envelope.split(":")
    if len(parts) != 3 or parts[0] != "v1":
        raise ValueError("Unsupported secret envelope.")
    return AESGCM(key).decrypt(base64.b64decode(parts[1]), base64.b64decode(parts[2]), None).decode()


# --------------------------------------------------------------------------
# Time and recurrence
# --------------------------------------------------------------------------
def iso(moment: datetime) -> str:
    """UTC ISO string with seconds precision, the same shape as db.now(), so strings sort correctly."""
    return moment.astimezone(_UTC).isoformat(timespec="seconds")


def parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(_UTC)


def _add_months(anchor: datetime, months: int) -> datetime:
    index = anchor.year * 12 + (anchor.month - 1) + months
    year, month = divmod(index, 12)
    month += 1
    day = min(anchor.day, calendar.monthrange(year, month)[1])
    return anchor.replace(year=year, month=month, day=day)


def _occurrence(anchor: datetime, recurrence: str, step: int) -> datetime:
    if recurrence == "daily":
        return anchor + timedelta(days=step)
    if recurrence == "weekly":
        return anchor + timedelta(weeks=step)
    if recurrence == "monthly":
        return _add_months(anchor, step)
    if recurrence == "yearly":
        return _add_months(anchor, step * 12)
    raise ValueError("Unknown recurrence")


def next_occurrence(anchor: datetime, recurrence: str, after: datetime,
                    ends_at: datetime | None = None) -> datetime | None:
    """First occurrence strictly after `after`, counted from the original anchor.

    Counting from the anchor stops month-end schedules drifting (31st -> 28th -> 28th), and
    skipping missed occurrences means downtime does not cause a burst of catch-up mail.
    Returns None for one-off schedules or when the next time is past `ends_at`.
    """
    if recurrence == "none":
        return None
    step = 1
    if recurrence in ("daily", "weekly"):
        unit = timedelta(days=1 if recurrence == "daily" else 7)
        step = max(1, int((after - anchor) / unit))
    candidate = _occurrence(anchor, recurrence, step)
    while candidate <= after:
        step += 1
        candidate = _occurrence(anchor, recurrence, step)
    if ends_at and candidate > ends_at:
        return None
    return candidate


def retry_delay(attempt: int) -> timedelta:
    """Exponential backoff: 2, 4, 8, 16 ... minutes, capped at 60."""
    return timedelta(minutes=min(60, 2 ** attempt))


def render_html(text: str) -> str:
    body = html.escape(text).replace("\r\n", "\n").replace("\n", "<br>")
    return f'<div style="font-family:Arial,sans-serif;font-size:14px;line-height:1.5">{body}</div>'


# --------------------------------------------------------------------------
# Transport
# --------------------------------------------------------------------------
class Transport(Protocol):
    def verify(self) -> None: ...
    def send(self, *, sender: str, to: list[str], subject: str, text: str, html: str) -> str: ...


class GmailTransport:
    def __init__(self, email: str, app_password: str):
        self.email, self.app_password = email, app_password

    def _connect(self) -> smtplib.SMTP_SSL:
        server = smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20)
        server.login(self.email, self.app_password)
        return server

    def verify(self) -> None:
        self._connect().quit()

    def send(self, *, sender: str, to: list[str], subject: str, text: str, html: str) -> str:
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = sender, ", ".join(to), subject
        message["Message-ID"] = f"<{new_id()}@clientsphere>"
        message.set_content(text)
        message.add_alternative(html, subtype="html")
        server = self._connect()
        try:
            server.send_message(message)
        finally:
            server.quit()
        return message["Message-ID"]


TransportFactory = Callable[[str, str], Transport]
_factory: TransportFactory = GmailTransport


def set_transport_factory(factory: TransportFactory | None) -> None:
    """Tests replace the SMTP layer so no real mail is sent."""
    global _factory
    _factory = factory or GmailTransport


def make_transport(email: str, app_password: str) -> Transport:
    return _factory(email, app_password)


# --------------------------------------------------------------------------
# Scheduler
# --------------------------------------------------------------------------
_run_lock = threading.Lock()


def _claim_due(limit: int) -> list[dict]:
    """Compare-and-set claim: only the caller whose UPDATE changes the row owns it."""
    moment = datetime.now(_UTC)
    now_s, stale_s = iso(moment), iso(moment - LOCK_TIMEOUT)
    due = ("((status = 'scheduled' AND next_run_at <= ?) OR (status = 'processing' AND locked_at < ?))")
    claimed: list[dict] = []
    with tx() as conn:
        ids = [r["id"] for r in conn.execute(
            f"SELECT id FROM mail_schedules WHERE {due} ORDER BY next_run_at LIMIT ?", (now_s, stale_s, limit))]
        for schedule_id in ids:
            cur = conn.execute(
                f"UPDATE mail_schedules SET status = 'processing', locked_at = ?, updated_at = ? WHERE id = ? AND {due}",
                (now_s, now_s, schedule_id, now_s, stale_s))
            if cur.rowcount == 1:
                claimed.append(dict(conn.execute("SELECT * FROM mail_schedules WHERE id = ?", (schedule_id,)).fetchone()))
    return claimed


def _deliver(schedule: dict) -> str:
    with tx() as conn:
        account = conn.execute(
            "SELECT smtp_email, encrypted_app_password FROM mail_accounts WHERE organization_id = ? AND user_id = ?",
            (schedule["organization_id"], schedule["owner_user_id"])).fetchone()
    if account is None:
        raise RuntimeError("The schedule owner has not connected a Gmail account.")
    transport = make_transport(account["smtp_email"], decrypt_secret(account["encrypted_app_password"]))
    text = schedule["body"]
    return transport.send(sender=account["smtp_email"], to=json.loads(schedule["recipients"]),
                          subject=schedule["subject"], text=text, html=render_html(text))


def _settle(schedule: dict) -> str:
    attempted = datetime.now(_UTC)
    try:
        message_id = _deliver(schedule)
    except Exception as exc:  # any delivery failure is recorded and retried, never raised
        error = str(exc)[:500] or exc.__class__.__name__
        attempts = schedule["attempts"] + 1
        exhausted = attempts >= _max_attempts
        with tx() as conn:
            conn.execute("INSERT INTO mail_send_log (id, schedule_id, organization_id, outcome, error, attempted_at)"
                         " VALUES (?,?,?,'failed',?,?)",
                         (new_id(), schedule["id"], schedule["organization_id"], error, iso(attempted)))
            conn.execute(
                "UPDATE mail_schedules SET status = ?, attempts = ?, last_error = ?, locked_at = NULL, updated_at = ?,"
                " next_run_at = ? WHERE id = ? AND status = 'processing'",
                ("failed" if exhausted else "scheduled", attempts, error, iso(attempted),
                 schedule["next_run_at"] if exhausted else iso(attempted + retry_delay(attempts)), schedule["id"]))
        return "failed"
    ends = parse_iso(schedule["recurrence_ends_at"]) if schedule["recurrence_ends_at"] else None
    upcoming = next_occurrence(parse_iso(schedule["anchor_at"]), schedule["recurrence"], datetime.now(_UTC), ends)
    with tx() as conn:
        conn.execute("INSERT INTO mail_send_log (id, schedule_id, organization_id, outcome, message_id, attempted_at)"
                     " VALUES (?,?,?,'sent',?,?)",
                     (new_id(), schedule["id"], schedule["organization_id"], message_id, iso(attempted)))
        conn.execute(
            "UPDATE mail_schedules SET status = ?, next_run_at = ?, attempts = 0, last_error = NULL, last_sent_at = ?,"
            " locked_at = NULL, updated_at = ? WHERE id = ? AND status = 'processing'",
            ("scheduled" if upcoming else "completed", iso(upcoming) if upcoming else schedule["next_run_at"],
             iso(attempted), iso(attempted), schedule["id"]))
    return "sent"


def run_due(limit: int = 20) -> dict[str, int]:
    """Send every due schedule once. Safe to call from several threads or processes."""
    summary = {"claimed": 0, "sent": 0, "failed": 0}
    if not _run_lock.acquire(blocking=False):
        return summary
    try:
        claimed = _claim_due(limit)
        summary["claimed"] = len(claimed)
        for schedule in claimed:
            summary[_settle(schedule)] += 1
    finally:
        _run_lock.release()
    return summary


_thread: threading.Thread | None = None


def start_scheduler(interval_seconds: int = 30) -> bool:
    """Start the background thread once per process. Returns False if it was already running."""
    global _thread
    if _thread is not None and _thread.is_alive():
        return False

    def loop() -> None:
        while True:
            try:
                run_due()
            except Exception as exc:  # keep the loop alive across transient database errors
                print(f"Mail scheduler tick failed: {exc}")
            time.sleep(interval_seconds)

    _thread = threading.Thread(target=loop, name="mail-scheduler", daemon=True)
    _thread.start()
    return True
