import pytest

import db
import services


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """A fresh database with one organization and one member per role."""
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "test.db"))
    db.init_db()
    services.bootstrap_admin("Acme", "acme", "Ada Admin", "admin@acme.test", "correct-horse-battery")
    admin = services.authenticate("admin@acme.test", "correct-horse-battery")
    people = {"crm_admin": admin}
    for role in ("sales_manager", "sales_rep", "marketing", "support"):
        services.create_member(admin, email=f"{role}@acme.test", full_name=role.title(),
                               password="correct-horse-battery", role=role)
        people[role] = services.authenticate(f"{role}@acme.test", "correct-horse-battery")
    return people
