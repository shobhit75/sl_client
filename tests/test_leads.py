import pytest

import services
from services import ServiceError


def test_create_and_list_lead_scoped_to_org(env):
    rep = env["sales_rep"]
    services.create_lead(rep, first_name="Grace", last_name="Hopper", email="Grace@Navy.test")
    leads = services.list_leads(rep)
    assert [l["first_name"] for l in leads] == ["Grace"]
    assert leads[0]["owner_user_id"] == rep.user_id


def test_duplicate_email_rejected_case_insensitive(env):
    rep = env["sales_rep"]
    services.create_lead(rep, first_name="A", last_name="B", email="x@y.test")
    with pytest.raises(ServiceError) as err:
        services.create_lead(rep, first_name="C", last_name="D", email="X@Y.test")
    assert err.value.code == "DUPLICATE_LEAD"


def test_support_role_cannot_create_lead(env):
    with pytest.raises(ServiceError) as err:
        services.create_lead(env["support"], first_name="A", last_name="B")
    assert err.value.code == "FORBIDDEN"


def test_rep_cannot_edit_another_reps_lead_but_manager_can(env):
    admin, rep, manager = env["crm_admin"], env["sales_rep"], env["sales_manager"]
    lead_id = services.create_lead(admin, first_name="A", last_name="B")
    with pytest.raises(ServiceError) as err:
        services.update_lead(rep, lead_id, status="qualified")
    assert err.value.code == "FORBIDDEN"
    services.update_lead(manager, lead_id, status="qualified")
    assert services.list_leads(admin, "qualified")[0]["id"] == lead_id


def test_only_admin_or_manager_can_reassign(env):
    rep, manager = env["sales_rep"], env["sales_manager"]
    lead_id = services.create_lead(rep, first_name="A", last_name="B")
    with pytest.raises(ServiceError) as err:
        services.update_lead(rep, lead_id, owner_user_id=manager.user_id)
    assert err.value.code == "OWNER_CHANGE_FORBIDDEN"
    services.update_lead(manager, lead_id, owner_user_id=manager.user_id)
    assert services.list_leads(manager)[0]["owner_user_id"] == manager.user_id


def test_invalid_status_rejected(env):
    admin = env["crm_admin"]
    lead_id = services.create_lead(admin, first_name="A", last_name="B")
    with pytest.raises(ServiceError) as err:
        services.update_lead(admin, lead_id, status="bogus")
    assert err.value.code == "INVALID_STATUS"


def test_other_organization_cannot_see_or_touch_lead(env):
    admin = env["crm_admin"]
    lead_id = services.create_lead(admin, first_name="A", last_name="B")
    services.bootstrap_admin("Other", "other", "Olga", "olga@other.test", "another-long-password")
    outsider = services.authenticate("olga@other.test", "another-long-password")
    assert services.list_leads(outsider) == []
    with pytest.raises(ServiceError) as err:
        services.update_lead(outsider, lead_id, status="qualified")
    assert err.value.code == "LEAD_NOT_FOUND"
    with pytest.raises(ServiceError):
        services.delete_lead(outsider, lead_id)


def test_delete_lead_writes_audit_event(env):
    admin = env["crm_admin"]
    lead_id = services.create_lead(admin, first_name="A", last_name="B")
    services.delete_lead(admin, lead_id)
    assert services.list_leads(admin) == []
    actions = [e["action"] for e in services.list_audit(admin)]
    assert "lead.created" in actions and "lead.deleted" in actions


def test_validation(env):
    admin = env["crm_admin"]
    with pytest.raises(ServiceError):
        services.create_lead(admin, first_name="", last_name="B")
    with pytest.raises(ServiceError):
        services.create_lead(admin, first_name="A", last_name="B", email="not-an-email")
