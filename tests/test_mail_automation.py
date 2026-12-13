import os
from datetime import datetime, timedelta, timezone

import pytest

import db
import mailer
import services
from services import ServiceError

UTC = timezone.utc
KEY = os.urandom(32).hex()


class FakeTransport:
    sent: list[dict] = []
    fail = False

    def __init__(self, email, password):
        self.email, self.password = email, password

    def verify(self):
        if FakeTransport.fail:
            raise RuntimeError("bad credentials")

    def send(self, **message):
        if FakeTransport.fail:
            raise RuntimeError("smtp down")
        FakeTransport.sent.append(message)
        return f"<{len(FakeTransport.sent)}@test>"


@pytest.fixture(autouse=True)
def mail(env):
    mailer.configure(KEY, max_attempts=2)
    mailer.set_transport_factory(FakeTransport)
    FakeTransport.sent, FakeTransport.fail = [], False
    yield
    mailer.set_transport_factory(None)
    mailer.configure(None, max_attempts=5)


def soon(hours=1):
    return datetime.now(UTC) + timedelta(hours=hours)


def make_due(schedule_id, **extra):
    sets = ", ".join(f"{k} = ?" for k in ("next_run_at", *extra))
    with db.tx() as conn:
        conn.execute(f"UPDATE mail_schedules SET {sets} WHERE id = ?",
                     (mailer.iso(datetime.now(UTC) - timedelta(minutes=1)), *extra.values(), schedule_id))


def connect(rep):
    services.connect_mail_account(rep, email="Sender@Gmail.test", app_password="abcd efgh ijkl mnop")


def test_secrets_round_trip_and_tamper_detected():
    key = bytes.fromhex(KEY)
    a, b = mailer.encrypt_secret("secret", key), mailer.encrypt_secret("secret", key)
    assert a != b and "secret" not in a
    assert mailer.decrypt_secret(a, key) == "secret"
    with pytest.raises(Exception):
        mailer.decrypt_secret(a, os.urandom(32))
    with pytest.raises(ValueError):
        mailer.parse_key("too-short")


def test_monthly_recurrence_does_not_drift_and_skips_missed():
    anchor = datetime(2026, 1, 31, 9, tzinfo=UTC)
    assert mailer.next_occurrence(anchor, "monthly", datetime(2026, 1, 31, 9, 0, 1, tzinfo=UTC)) == datetime(2026, 2, 28, 9, tzinfo=UTC)
    assert mailer.next_occurrence(anchor, "monthly", datetime(2026, 2, 28, 9, 0, 1, tzinfo=UTC)) == datetime(2026, 3, 31, 9, tzinfo=UTC)
    daily = datetime(2026, 1, 1, tzinfo=UTC)
    assert mailer.next_occurrence(daily, "daily", datetime(2026, 1, 10, 12, tzinfo=UTC)) == datetime(2026, 1, 11, tzinfo=UTC)
    assert mailer.next_occurrence(daily, "daily", datetime(2026, 1, 10, tzinfo=UTC), datetime(2026, 1, 10, 12, tzinfo=UTC)) is None
    assert mailer.next_occurrence(daily, "none", daily) is None
    assert mailer.next_occurrence(datetime(2024, 2, 29, tzinfo=UTC), "yearly", datetime(2024, 3, 1, tzinfo=UTC)) == datetime(2025, 2, 28, tzinfo=UTC)


def test_html_is_escaped():
    out = mailer.render_html("<script>x</script>\nline")
    assert "<script>" not in out and "&lt;script&gt;" in out and "<br>" in out


def test_password_encrypted_at_rest_and_not_exposed(env):
    rep = env["sales_rep"]
    connect(rep)
    with db.tx() as conn:
        stored = conn.execute("SELECT * FROM mail_accounts").fetchone()
    assert stored["encrypted_app_password"].startswith("v1:") and "abcd" not in stored["encrypted_app_password"]
    status = services.get_mail_account(rep)
    assert status["email"] == "sender@gmail.test" and "app_password" not in status


def test_bad_credentials_rejected(env):
    FakeTransport.fail = True
    with pytest.raises(ServiceError) as err:
        connect(env["sales_rep"])
    assert err.value.code == "SMTP_REJECTED"


def test_connect_requires_server_key_and_sender_role(env):
    with pytest.raises(ServiceError) as err:
        connect(env["support"])
    assert err.value.code == "FORBIDDEN"
    mailer.configure(None)
    with pytest.raises(ServiceError) as err:
        connect(env["sales_rep"])
    assert err.value.code == "MAIL_NOT_CONFIGURED"


def test_scheduling_needs_account_and_valid_input(env):
    rep = env["sales_rep"]
    with pytest.raises(ServiceError) as err:
        services.create_mail_schedule(rep, subject="Hi", body="x", recipients="a@x.test", scheduled_at=soon())
    assert err.value.code == "NO_MAIL_ACCOUNT"
    connect(rep)
    for bad in ({"recipients": "nope"}, {"recipients": ""}, {"subject": " "},
                {"recurrence": "daily", "recurrence_ends_at": soon(-5)}, {"recurrence_ends_at": soon(5)}):
        args = {"subject": "Hi", "body": "x", "recipients": "a@x.test", "scheduled_at": soon(), **bad}
        with pytest.raises(ServiceError):
            services.create_mail_schedule(rep, **args)


def test_due_mail_sent_once_future_untouched(env):
    rep = env["sales_rep"]
    connect(rep)
    due = services.create_mail_schedule(rep, subject="Due", body="Hello\nthere", recipients="A@X.test, a@x.test", scheduled_at=soon())
    later = services.create_mail_schedule(rep, subject="Later", body="x", recipients="b@x.test", scheduled_at=soon())
    make_due(due)
    assert mailer.run_due()["sent"] == 1
    assert mailer.run_due()["claimed"] == 0
    assert len(FakeTransport.sent) == 1 and FakeTransport.sent[0]["to"] == ["a@x.test"]
    status = {s["id"]: s["status"] for s in services.list_mail_schedules(rep)}
    assert status[due] == "completed" and status[later] == "scheduled"
    assert services.mail_schedule_log(rep, due)[0]["outcome"] == "sent"


def test_recurring_rescheduled_to_future(env):
    rep = env["sales_rep"]
    connect(rep)
    sid = services.create_mail_schedule(rep, subject="Daily", body="x", recipients="c@x.test", scheduled_at=soon(), recurrence="daily")
    with db.tx() as conn:
        conn.execute("UPDATE mail_schedules SET anchor_at = ? WHERE id = ?", (mailer.iso(datetime.now(UTC) - timedelta(days=3)), sid))
    make_due(sid)
    mailer.run_due()
    row = services.list_mail_schedules(rep)[0]
    assert row["status"] == "scheduled" and mailer.parse_iso(row["next_run_at"]) > datetime.now(UTC)


def test_failures_back_off_then_fail_then_retry_and_cancel(env):
    rep = env["sales_rep"]
    connect(rep)
    FakeTransport.fail = True
    sid = services.create_mail_schedule(rep, subject="Flaky", body="x", recipients="d@x.test", scheduled_at=soon())
    make_due(sid)
    mailer.run_due()
    row = services.list_mail_schedules(rep)[0]
    assert row["status"] == "scheduled" and row["attempts"] == 1 and mailer.parse_iso(row["next_run_at"]) > datetime.now(UTC)
    make_due(sid)
    mailer.run_due()
    assert services.list_mail_schedules(rep)[0]["status"] == "failed"
    FakeTransport.fail = False
    services.retry_mail_schedule(rep, sid)
    assert services.list_mail_schedules(rep)[0]["status"] == "scheduled"
    services.cancel_mail_schedule(rep, sid)
    assert services.list_mail_schedules(rep)[0]["status"] == "cancelled"
    with pytest.raises(ServiceError):
        services.retry_mail_schedule(rep, sid)


def test_stale_processing_lock_is_reclaimed(env):
    rep = env["sales_rep"]
    connect(rep)
    sid = services.create_mail_schedule(rep, subject="Crash", body="x", recipients="e@x.test", scheduled_at=soon())
    make_due(sid, status="processing", locked_at=mailer.iso(datetime.now(UTC) - timedelta(minutes=30)))
    assert mailer.run_due()["sent"] == 1


def test_visibility_and_cross_org_isolation(env):
    rep, manager = env["sales_rep"], env["sales_manager"]
    connect(rep)
    sid = services.create_mail_schedule(rep, subject="Mine", body="x", recipients="f@x.test", scheduled_at=soon())
    assert [s["id"] for s in services.list_mail_schedules(manager)] == [sid]
    assert services.list_mail_schedules(env["marketing"]) == []
    with pytest.raises(ServiceError) as err:
        services.cancel_mail_schedule(env["marketing"], sid)
    assert err.value.code == "SCHEDULE_NOT_FOUND"
    services.bootstrap_admin("Other", "other", "Olga", "olga@other.test", "correct-horse-battery")
    olga = services.authenticate("olga@other.test", "correct-horse-battery")
    assert services.list_mail_schedules(olga) == []
    with pytest.raises(ServiceError):
        services.mail_schedule_log(olga, sid)
