import pytest

import db
import metrics
import services
from services import ServiceError


def test_login_failures_are_generic(env):
    with pytest.raises(ServiceError) as wrong_pw:
        services.authenticate("admin@acme.test", "wrong-password-here")
    with pytest.raises(ServiceError) as no_user:
        services.authenticate("ghost@acme.test", "wrong-password-here")
    assert wrong_pw.value.code == no_user.value.code == "INVALID_CREDENTIALS"
    assert wrong_pw.value.message == no_user.value.message


def test_passwords_are_hashed(env):
    with db.tx() as conn:
        stored = conn.execute("SELECT password_hash FROM users WHERE email='admin@acme.test'").fetchone()[0]
    assert stored.startswith("$2") and "correct-horse" not in stored


def test_short_bootstrap_password_rejected(env):
    with pytest.raises(ServiceError):
        services.bootstrap_admin("X", "x", "Y", "y@x.test", "short")


def test_bootstrap_is_idempotent(env):
    services.bootstrap_admin("Acme Renamed", "acme", "Ada Admin", "admin@acme.test", "correct-horse-battery")
    assert services.authenticate("admin@acme.test", "correct-horse-battery").organization_name == "Acme Renamed"


def test_deactivated_membership_ends_session(env):
    rep = env["sales_rep"]
    with db.tx() as conn:
        conn.execute("UPDATE organization_memberships SET is_active = 0 WHERE user_id = ?", (rep.user_id,))
    assert services.reload_auth(rep) is None
    with pytest.raises(ServiceError):
        services.authenticate("sales_rep@acme.test", "correct-horse-battery")


def test_role_is_refreshed_from_database(env):
    rep = env["sales_rep"]
    with db.tx() as conn:
        conn.execute("UPDATE organization_memberships SET role='support' WHERE user_id=?", (rep.user_id,))
    assert services.reload_auth(rep).role == "support"


def test_only_admin_manages_team_and_audit_is_restricted(env):
    with pytest.raises(ServiceError):
        services.create_member(env["sales_manager"], email="z@acme.test", full_name="Z",
                               password="correct-horse-battery", role="sales_rep")
    with pytest.raises(ServiceError):
        services.list_audit(env["sales_rep"])
    assert services.list_audit(env["sales_manager"]) is not None


def test_sales_summary_matches_original_intelligence_service():
    summary = metrics.sales_summary(
        [{"amount": 10000, "probability": 50}, {"amount": 5000, "probability": 80}],
        leads_created=20, leads_qualified=5, average_sales_cycle_days=30)
    assert summary.pipeline_value == 15000
    assert summary.weighted_forecast == 9000
    assert summary.lead_qualification_rate == 25
    assert summary.sales_velocity_days == 30
    assert summary.opportunity_count == 2
    assert len(summary.assumptions) == 3


def test_sales_summary_edge_cases():
    assert metrics.sales_summary([], 0, 0, 0).lead_qualification_rate == 0.0
    with pytest.raises(ValueError):
        metrics.sales_summary([{"amount": 1, "probability": 101}], 0, 0, 0)
    with pytest.raises(ValueError):
        metrics.sales_summary([{"amount": -1, "probability": 10}], 0, 0, 0)
