import pytest

import services
from services import ServiceError


def test_contact_can_belong_to_multiple_companies_first_is_primary(env):
    admin = env["crm_admin"]
    a = services.create_company(admin, name="Alpha")
    b = services.create_company(admin, name="Beta")
    contact_id = services.create_contact(admin, first_name="Ann", last_name="Lee", company_ids=[a, b, a])
    contact = services.list_contacts(admin)[0]
    assert contact["id"] == contact_id
    assert {c["name"] for c in contact["companies"]} == {"Alpha", "Beta"}
    assert [c["name"] for c in contact["companies"] if c["is_primary"]] == ["Alpha"]
    counts = {c["name"]: c["contact_count"] for c in services.list_companies(admin)}
    assert counts == {"Alpha": 1, "Beta": 1}


def test_contact_rejects_company_from_another_org(env):
    admin = env["crm_admin"]
    services.bootstrap_admin("Other", "other", "Olga", "olga@other.test", "another-long-password")
    outsider = services.authenticate("olga@other.test", "another-long-password")
    foreign = services.create_company(outsider, name="Foreign")
    with pytest.raises(ServiceError) as err:
        services.create_contact(admin, first_name="A", last_name="B", company_ids=[foreign])
    assert err.value.code == "COMPANY_NOT_FOUND"
    assert services.list_contacts(admin) == []  # transaction rolled back


def test_link_primary_demotes_previous_primary(env):
    admin = env["crm_admin"]
    a = services.create_company(admin, name="Alpha")
    b = services.create_company(admin, name="Beta")
    contact_id = services.create_contact(admin, first_name="Ann", last_name="Lee", company_ids=[a])
    services.link_company(admin, contact_id, b, relationship_title="CTO", is_primary=True)
    companies = {c["name"]: c for c in services.list_contacts(admin)[0]["companies"]}
    assert companies["Beta"]["is_primary"] and not companies["Alpha"]["is_primary"]
    assert companies["Beta"]["relationship_title"] == "CTO"


def test_unlink_company_and_missing_relationship(env):
    admin = env["crm_admin"]
    a = services.create_company(admin, name="Alpha")
    contact_id = services.create_contact(admin, first_name="Ann", last_name="Lee", company_ids=[a])
    services.unlink_company(admin, contact_id, a)
    assert services.list_contacts(admin)[0]["companies"] == []
    with pytest.raises(ServiceError) as err:
        services.unlink_company(admin, contact_id, a)
    assert err.value.code == "RELATIONSHIP_NOT_FOUND"


def test_deleting_company_removes_links_not_contacts(env):
    admin = env["crm_admin"]
    a = services.create_company(admin, name="Alpha")
    services.create_contact(admin, first_name="Ann", last_name="Lee", company_ids=[a])
    services.delete_company(admin, a)
    contacts = services.list_contacts(admin)
    assert len(contacts) == 1 and contacts[0]["companies"] == []


def test_company_permissions(env):
    with pytest.raises(ServiceError):
        services.create_company(env["sales_rep"], name="Nope")
    company_id = services.create_company(env["marketing"], name="Okay")
    with pytest.raises(ServiceError):
        services.delete_company(env["marketing"], company_id)
    services.delete_company(env["sales_manager"], company_id)


def test_support_can_link_but_rep_cannot_edit_others_contact(env):
    admin, rep, support = env["crm_admin"], env["sales_rep"], env["support"]
    a = services.create_company(admin, name="Alpha")
    contact_id = services.create_contact(admin, first_name="Ann", last_name="Lee")
    services.link_company(support, contact_id, a)
    with pytest.raises(ServiceError):
        services.update_contact(rep, contact_id, first_name="Zed")
    with pytest.raises(ServiceError):
        services.delete_contact(rep, contact_id)


def test_company_website_validation(env):
    with pytest.raises(ServiceError):
        services.create_company(env["crm_admin"], name="Bad", website="not a url")
    services.create_company(env["crm_admin"], name="Good", website="https://good.example.com")


def test_search(env):
    admin = env["crm_admin"]
    services.create_company(admin, name="Alpha Labs", industry="Biotech")
    services.create_company(admin, name="Beta", industry="Retail")
    assert [c["name"] for c in services.list_companies(admin, "bio")] == ["Alpha Labs"]
