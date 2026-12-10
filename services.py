"""Business rules for the Streamlit edition of ClientSphere.

This module is the equivalent of the Express API: it owns authentication,
organization scoping, role checks and audit events. The UI never touches the
database directly and never supplies an authoritative role.
"""
from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

import bcrypt

import db
from db import LEAD_STATUSES, ROLES, new_id, now, tx

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_BOOTSTRAP_PASSWORD = 14


class ServiceError(Exception):
    """A user-presentable failure with a stable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Auth:
    user_id: str
    full_name: str
    email: str
    organization_id: str
    organization_name: str
    role: str


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------
def _clean(value: str | None, *, max_len: int, required: bool = False, label: str = "Field") -> str | None:
    text = (value or "").strip()
    if not text:
        if required:
            raise ServiceError("VALIDATION_ERROR", f"{label} is required.")
        return None
    if len(text) > max_len:
        raise ServiceError("VALIDATION_ERROR", f"{label} must be at most {max_len} characters.")
    return text


def _email(value: str | None) -> str | None:
    text = _clean(value, max_len=255, label="Email")
    if text and not EMAIL_RE.match(text):
        raise ServiceError("VALIDATION_ERROR", "Enter a valid email address.")
    return text


def _url(value: str | None) -> str | None:
    text = _clean(value, max_len=255, label="Website")
    if text and not re.match(r"^https?://[^\s/]+\.[^\s]+$", text, re.IGNORECASE):
        raise ServiceError("VALIDATION_ERROR", "Website must be a full URL such as https://example.com.")
    return text


def _audit(conn: sqlite3.Connection, auth: Auth, entity_type: str, entity_id: str,
           action: str, metadata: dict[str, Any] | None = None) -> None:
    conn.execute(
        "INSERT INTO audit_events (id, organization_id, actor_user_id, entity_type, entity_id, action, metadata, occurred_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (new_id(), auth.organization_id, auth.user_id, entity_type, entity_id, action,
         json.dumps(metadata or {}), now()),
    )


# --------------------------------------------------------------------------
# Authorization
# --------------------------------------------------------------------------
def require_roles(auth: Auth, *roles: str) -> None:
    if auth.role not in roles:
        raise ServiceError("FORBIDDEN", "You do not have permission to perform this action.")


def can_edit_owned(auth: Auth, owner_user_id: str | None) -> bool:
    """Admins and managers edit anything; a sales rep edits only records they own."""
    return auth.role in ("crm_admin", "sales_manager") or (
        auth.role == "sales_rep" and owner_user_id == auth.user_id
    )


def can_manage_relationships(auth: Auth, owner_user_id: str | None) -> bool:
    return can_edit_owned(auth, owner_user_id) or auth.role in ("marketing", "support")


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------
def _hash(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def authenticate(email: str, password: str, organization_id: str | None = None) -> Auth:
    """Verify credentials and resolve the active organization membership."""
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email) or not password:
        raise ServiceError("VALIDATION_ERROR", "Enter a valid email and password.")
    with tx() as conn:
        user = conn.execute(
            "SELECT id, email, full_name, password_hash FROM users WHERE email = ? AND is_active = 1",
            (email,),
        ).fetchone()
        valid = bool(user) and bcrypt.checkpw(password.encode(), user["password_hash"].encode())
        if not valid:
            raise ServiceError("INVALID_CREDENTIALS", "Email or password is incorrect.")
        memberships = conn.execute(
            "SELECT m.organization_id, m.role, o.name AS organization_name"
            " FROM organization_memberships m JOIN organizations o ON o.id = m.organization_id"
            " WHERE m.user_id = ? AND m.is_active = 1 ORDER BY m.created_at",
            (user["id"],),
        ).fetchall()
    selected = next((m for m in memberships if m["organization_id"] == organization_id), None) \
        if organization_id else (memberships[0] if memberships else None)
    if not selected:
        raise ServiceError("NO_ORGANIZATION_ACCESS",
                           "This account has no active access to the selected organization.")
    return Auth(user["id"], user["full_name"], user["email"], selected["organization_id"],
                selected["organization_name"], selected["role"])


def reload_auth(auth: Auth) -> Auth | None:
    """Re-check membership and active flags on every rerun (the API did this per request)."""
    with tx() as conn:
        row = conn.execute(
            "SELECT m.role, o.name AS organization_name, u.full_name, u.email"
            " FROM organization_memberships m"
            " JOIN users u ON u.id = m.user_id"
            " JOIN organizations o ON o.id = m.organization_id"
            " WHERE m.user_id = ? AND m.organization_id = ? AND m.is_active = 1 AND u.is_active = 1",
            (auth.user_id, auth.organization_id),
        ).fetchone()
    if not row:
        return None
    return Auth(auth.user_id, row["full_name"], row["email"], auth.organization_id,
                row["organization_name"], row["role"])


def bootstrap_admin(org_name: str, org_slug: str, full_name: str, email: str, password: str) -> None:
    """Provision the first administrator (equivalent of `npm run db:seed`). Idempotent."""
    org_name, org_slug, full_name = org_name.strip(), org_slug.strip(), full_name.strip()
    email = email.strip().lower()
    if not (org_name and org_slug and full_name and EMAIL_RE.match(email)) \
            or len(password or "") < MIN_BOOTSTRAP_PASSWORD:
        raise ServiceError(
            "VALIDATION_ERROR",
            f"Provide organization, admin name, a valid email and a password of at least {MIN_BOOTSTRAP_PASSWORD} characters.",
        )
    ts = now()
    with tx() as conn:
        org = conn.execute("SELECT id FROM organizations WHERE slug = ?", (org_slug,)).fetchone()
        if org:
            org_id = org["id"]
            conn.execute("UPDATE organizations SET name = ? WHERE id = ?", (org_name, org_id))
        else:
            org_id = new_id()
            conn.execute("INSERT INTO organizations (id, name, slug, created_at) VALUES (?,?,?,?)",
                         (org_id, org_name, org_slug, ts))
        user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        pw_hash = _hash(password)
        if user:
            user_id = user["id"]
            conn.execute("UPDATE users SET full_name=?, password_hash=?, is_active=1, updated_at=? WHERE id=?",
                         (full_name, pw_hash, ts, user_id))
        else:
            user_id = new_id()
            conn.execute(
                "INSERT INTO users (id, email, full_name, password_hash, created_at, updated_at) VALUES (?,?,?,?,?,?)",
                (user_id, email, full_name, pw_hash, ts, ts))
        conn.execute(
            "INSERT INTO organization_memberships (organization_id, user_id, role, is_active, created_at)"
            " VALUES (?,?, 'crm_admin', 1, ?)"
            " ON CONFLICT (organization_id, user_id) DO UPDATE SET role='crm_admin', is_active=1",
            (org_id, user_id, ts))


def has_users() -> bool:
    with tx() as conn:
        return conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None


def create_member(auth: Auth, *, email: str, full_name: str, password: str, role: str) -> str:
    """Admin-only account provisioning (the original exposes this only through the seed script)."""
    require_roles(auth, "crm_admin")
    email = (email or "").strip().lower()
    full_name = _clean(full_name, max_len=160, required=True, label="Full name")
    if not EMAIL_RE.match(email):
        raise ServiceError("VALIDATION_ERROR", "Enter a valid email address.")
    if role not in ROLES:
        raise ServiceError("VALIDATION_ERROR", "Choose a valid role.")
    if len(password or "") < MIN_BOOTSTRAP_PASSWORD:
        raise ServiceError("VALIDATION_ERROR",
                           f"Password must be at least {MIN_BOOTSTRAP_PASSWORD} characters.")
    ts = now()
    with tx() as conn:
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            user_id = existing["id"]
            if conn.execute("SELECT 1 FROM organization_memberships WHERE organization_id=? AND user_id=?",
                            (auth.organization_id, user_id)).fetchone():
                raise ServiceError("DUPLICATE_MEMBER", "This person is already a member of the organization.")
        else:
            user_id = new_id()
            conn.execute(
                "INSERT INTO users (id, email, full_name, password_hash, created_at, updated_at) VALUES (?,?,?,?,?,?)",
                (user_id, email, full_name, _hash(password), ts, ts))
        conn.execute(
            "INSERT INTO organization_memberships (organization_id, user_id, role, is_active, created_at) VALUES (?,?,?,1,?)",
            (auth.organization_id, user_id, role, ts))
        _audit(conn, auth, "user", user_id, "user.invited", {"role": role})
    return user_id


def list_members(auth: Auth) -> list[dict[str, Any]]:
    with tx() as conn:
        rows = conn.execute(
            "SELECT u.id, u.full_name, u.email, m.role, m.is_active FROM organization_memberships m"
            " JOIN users u ON u.id = m.user_id WHERE m.organization_id = ? ORDER BY u.full_name",
            (auth.organization_id,)).fetchall()
    return [dict(r) for r in rows]


# --------------------------------------------------------------------------
# Leads
# --------------------------------------------------------------------------
LEAD_COLUMNS = ("id, first_name, last_name, email, company_name, job_title, source, status, score,"
                " owner_user_id, created_at, updated_at")


def list_leads(auth: Auth, status: str | None = None, search: str | None = None) -> list[dict[str, Any]]:
    if status and status not in LEAD_STATUSES:
        raise ServiceError("INVALID_STATUS", "Choose a valid lead status.")
    sql = f"SELECT {LEAD_COLUMNS} FROM leads WHERE organization_id = ?"
    params: list[Any] = [auth.organization_id]
    if status:
        sql += " AND status = ?"
        params.append(status)
    if search and search.strip():
        like = f"%{search.strip()[:120]}%"
        sql += " AND (first_name LIKE ? OR last_name LIKE ? OR COALESCE(email,'') LIKE ? OR COALESCE(company_name,'') LIKE ?)"
        params += [like, like, like, like]
    sql += " ORDER BY created_at DESC"
    with tx() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def create_lead(auth: Auth, *, first_name: str, last_name: str, email: str | None = None,
                company_name: str | None = None, job_title: str | None = None,
                source: str = "manual") -> str:
    require_roles(auth, "crm_admin", "sales_manager", "sales_rep", "marketing")
    first = _clean(first_name, max_len=100, required=True, label="First name")
    last = _clean(last_name, max_len=100, required=True, label="Last name")
    mail = _email(email)
    company = _clean(company_name, max_len=200, label="Company")
    title = _clean(job_title, max_len=120, label="Job title")
    src = _clean(source, max_len=80, label="Source") or "manual"
    lead_id, ts = new_id(), now()
    try:
        with tx() as conn:
            conn.execute(
                "INSERT INTO leads (id, organization_id, first_name, last_name, email, normalized_email, company_name,"
                " job_title, source, owner_user_id, created_by_user_id, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (lead_id, auth.organization_id, first, last, mail, mail.lower() if mail else None, company,
                 title, src, auth.user_id, auth.user_id, ts, ts))
            _audit(conn, auth, "lead", lead_id, "lead.created", {"source": src})
    except sqlite3.IntegrityError as exc:
        raise ServiceError("DUPLICATE_LEAD", "A lead with this email already exists in this organization.") from exc
    return lead_id


def update_lead(auth: Auth, lead_id: str, **changes: Any) -> None:
    allowed = {"first_name", "last_name", "email", "company_name", "job_title", "source", "status", "owner_user_id"}
    changes = {k: v for k, v in changes.items() if k in allowed and v is not None}
    if not changes:
        raise ServiceError("VALIDATION_ERROR", "Provide at least one valid field to update.")
    if "status" in changes and changes["status"] not in LEAD_STATUSES:
        raise ServiceError("INVALID_STATUS", "Choose a valid lead status.")
    if "email" in changes:
        changes["email"] = _email(changes["email"])
        changes["normalized_email"] = changes["email"].lower() if changes["email"] else None
    try:
        with tx() as conn:
            existing = conn.execute("SELECT owner_user_id FROM leads WHERE id = ? AND organization_id = ?",
                                    (lead_id, auth.organization_id)).fetchone()
            if not existing:
                raise ServiceError("LEAD_NOT_FOUND", "Lead was not found.")
            if not can_edit_owned(auth, existing["owner_user_id"]):
                raise ServiceError("FORBIDDEN", "You cannot edit this lead.")
            if "owner_user_id" in changes:
                if auth.role not in ("crm_admin", "sales_manager"):
                    raise ServiceError("OWNER_CHANGE_FORBIDDEN",
                                       "Only CRM administrators and sales managers can reassign leads.")
                member = conn.execute(
                    "SELECT 1 FROM organization_memberships WHERE organization_id=? AND user_id=? AND is_active=1",
                    (auth.organization_id, changes["owner_user_id"])).fetchone()
                if not member:
                    raise ServiceError("OWNER_NOT_FOUND", "The new owner is not an active member of this organization.")
            sets = ", ".join(f"{col} = ?" for col in changes) + ", updated_at = ?"
            conn.execute(f"UPDATE leads SET {sets} WHERE id = ? AND organization_id = ?",
                         [*changes.values(), now(), lead_id, auth.organization_id])
            _audit(conn, auth, "lead", lead_id, "lead.updated",
                   {"fields": [k for k in changes if k != "normalized_email"]})
    except sqlite3.IntegrityError as exc:
        raise ServiceError("DUPLICATE_LEAD", "Another lead in this organization uses that email.") from exc


def delete_lead(auth: Auth, lead_id: str) -> None:
    with tx() as conn:
        existing = conn.execute("SELECT owner_user_id FROM leads WHERE id = ? AND organization_id = ?",
                                (lead_id, auth.organization_id)).fetchone()
        if not existing:
            raise ServiceError("LEAD_NOT_FOUND", "Lead was not found.")
        if not can_edit_owned(auth, existing["owner_user_id"]):
            raise ServiceError("FORBIDDEN", "You cannot delete this lead.")
        _audit(conn, auth, "lead", lead_id, "lead.deleted")
        conn.execute("DELETE FROM leads WHERE id = ? AND organization_id = ?", (lead_id, auth.organization_id))


def lead_stats(auth: Auth) -> dict[str, int]:
    with tx() as conn:
        rows = conn.execute("SELECT status, count(*) AS n FROM leads WHERE organization_id = ? GROUP BY status",
                            (auth.organization_id,)).fetchall()
    counts = {status: 0 for status in LEAD_STATUSES}
    counts.update({r["status"]: r["n"] for r in rows})
    counts["total"] = sum(counts[s] for s in LEAD_STATUSES)
    return counts


# --------------------------------------------------------------------------
# Companies
# --------------------------------------------------------------------------
def list_companies(auth: Auth, search: str | None = None) -> list[dict[str, Any]]:
    sql = ("SELECT c.id, c.name, c.website, c.industry, c.phone, c.created_at, c.updated_at,"
           " (SELECT count(*) FROM contact_companies cc WHERE cc.organization_id = c.organization_id"
           "  AND cc.company_id = c.id) AS contact_count"
           " FROM companies c WHERE c.organization_id = ?")
    params: list[Any] = [auth.organization_id]
    if search and search.strip():
        like = f"%{search.strip()[:120]}%"
        sql += " AND (c.name LIKE ? OR COALESCE(c.industry,'') LIKE ?)"
        params += [like, like]
    sql += " ORDER BY c.name COLLATE NOCASE"
    with tx() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def create_company(auth: Auth, *, name: str, website: str | None = None, industry: str | None = None,
                   phone: str | None = None) -> str:
    require_roles(auth, "crm_admin", "sales_manager", "marketing")
    values = (_clean(name, max_len=200, required=True, label="Company name"), _url(website),
              _clean(industry, max_len=120, label="Industry"), _clean(phone, max_len=40, label="Phone"))
    company_id, ts = new_id(), now()
    with tx() as conn:
        conn.execute(
            "INSERT INTO companies (id, organization_id, name, website, industry, phone, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?)", (company_id, auth.organization_id, *values, ts, ts))
        _audit(conn, auth, "company", company_id, "company.created", {"name": values[0]})
    return company_id


def update_company(auth: Auth, company_id: str, **changes: Any) -> None:
    require_roles(auth, "crm_admin", "sales_manager", "marketing")
    cleaned: dict[str, Any] = {}
    if "name" in changes:
        cleaned["name"] = _clean(changes["name"], max_len=200, required=True, label="Company name")
    if "website" in changes:
        cleaned["website"] = _url(changes["website"])
    if "industry" in changes:
        cleaned["industry"] = _clean(changes["industry"], max_len=120, label="Industry")
    if "phone" in changes:
        cleaned["phone"] = _clean(changes["phone"], max_len=40, label="Phone")
    if not cleaned:
        raise ServiceError("VALIDATION_ERROR", "Provide at least one valid company field.")
    with tx() as conn:
        if not conn.execute("SELECT 1 FROM companies WHERE id=? AND organization_id=?",
                            (company_id, auth.organization_id)).fetchone():
            raise ServiceError("COMPANY_NOT_FOUND", "Company was not found.")
        sets = ", ".join(f"{col} = ?" for col in cleaned) + ", updated_at = ?"
        conn.execute(f"UPDATE companies SET {sets} WHERE id = ? AND organization_id = ?",
                     [*cleaned.values(), now(), company_id, auth.organization_id])
        _audit(conn, auth, "company", company_id, "company.updated", {"fields": list(cleaned)})


def delete_company(auth: Auth, company_id: str) -> None:
    require_roles(auth, "crm_admin", "sales_manager")
    with tx() as conn:
        if not conn.execute("SELECT 1 FROM companies WHERE id=? AND organization_id=?",
                            (company_id, auth.organization_id)).fetchone():
            raise ServiceError("COMPANY_NOT_FOUND", "Company was not found.")
        _audit(conn, auth, "company", company_id, "company.deleted")
        conn.execute("DELETE FROM companies WHERE id=? AND organization_id=?", (company_id, auth.organization_id))


# --------------------------------------------------------------------------
# Contacts
# --------------------------------------------------------------------------
def _contact_companies(conn: sqlite3.Connection, auth: Auth, contact_ids: list[str]) -> dict[str, list[dict[str, Any]]]:
    if not contact_ids:
        return {}
    marks = ",".join("?" * len(contact_ids))
    rows = conn.execute(
        f"SELECT cc.contact_id, c.id, c.name, cc.relationship_title, cc.is_primary FROM contact_companies cc"
        f" JOIN companies c ON c.id = cc.company_id AND c.organization_id = cc.organization_id"
        f" WHERE cc.organization_id = ? AND cc.contact_id IN ({marks}) ORDER BY cc.is_primary DESC, c.name",
        [auth.organization_id, *contact_ids]).fetchall()
    grouped: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        grouped.setdefault(r["contact_id"], []).append(
            {"id": r["id"], "name": r["name"], "relationship_title": r["relationship_title"],
             "is_primary": bool(r["is_primary"])})
    return grouped


def list_contacts(auth: Auth, search: str | None = None) -> list[dict[str, Any]]:
    sql = ("SELECT id, first_name, last_name, email, phone, job_title, owner_user_id, created_at, updated_at"
           " FROM contacts WHERE organization_id = ?")
    params: list[Any] = [auth.organization_id]
    if search and search.strip():
        like = f"%{search.strip()[:120]}%"
        sql += " AND (first_name LIKE ? OR last_name LIKE ? OR COALESCE(email,'') LIKE ?)"
        params += [like, like, like]
    sql += " ORDER BY last_name COLLATE NOCASE, first_name COLLATE NOCASE"
    with tx() as conn:
        contacts = [dict(r) for r in conn.execute(sql, params).fetchall()]
        companies = _contact_companies(conn, auth, [c["id"] for c in contacts])
    for contact in contacts:
        contact["companies"] = companies.get(contact["id"], [])
    return contacts


def create_contact(auth: Auth, *, first_name: str, last_name: str, email: str | None = None,
                   phone: str | None = None, job_title: str | None = None,
                   company_ids: list[str] | None = None) -> str:
    require_roles(auth, *ROLES)
    first = _clean(first_name, max_len=100, required=True, label="First name")
    last = _clean(last_name, max_len=100, required=True, label="Last name")
    mail = _email(email)
    phone_v = _clean(phone, max_len=40, label="Phone")
    title = _clean(job_title, max_len=120, label="Job title")
    ids = list(dict.fromkeys(company_ids or []))
    contact_id, ts = new_id(), now()
    with tx() as conn:
        if ids:
            marks = ",".join("?" * len(ids))
            found = conn.execute(f"SELECT count(*) AS n FROM companies WHERE organization_id = ? AND id IN ({marks})",
                                 [auth.organization_id, *ids]).fetchone()["n"]
            if found != len(ids):
                raise ServiceError("COMPANY_NOT_FOUND",
                                   "One or more selected companies were not found in this organization.")
        conn.execute(
            "INSERT INTO contacts (id, organization_id, first_name, last_name, email, phone, job_title, owner_user_id,"
            " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (contact_id, auth.organization_id, first, last, mail, phone_v, title, auth.user_id, ts, ts))
        for index, company_id in enumerate(ids):
            conn.execute(
                "INSERT INTO contact_companies (organization_id, contact_id, company_id, is_primary, created_at)"
                " VALUES (?,?,?,?,?)", (auth.organization_id, contact_id, company_id, int(index == 0), ts))
        _audit(conn, auth, "contact", contact_id, "contact.created",
               {"firstName": first, "lastName": last, "companyIds": ids})
    return contact_id


def update_contact(auth: Auth, contact_id: str, **changes: Any) -> None:
    cleaned: dict[str, Any] = {}
    if "first_name" in changes:
        cleaned["first_name"] = _clean(changes["first_name"], max_len=100, required=True, label="First name")
    if "last_name" in changes:
        cleaned["last_name"] = _clean(changes["last_name"], max_len=100, required=True, label="Last name")
    if "email" in changes:
        cleaned["email"] = _email(changes["email"])
    if "phone" in changes:
        cleaned["phone"] = _clean(changes["phone"], max_len=40, label="Phone")
    if "job_title" in changes:
        cleaned["job_title"] = _clean(changes["job_title"], max_len=120, label="Job title")
    if not cleaned:
        raise ServiceError("VALIDATION_ERROR", "Provide at least one valid contact field.")
    with tx() as conn:
        existing = conn.execute("SELECT owner_user_id FROM contacts WHERE id=? AND organization_id=?",
                                (contact_id, auth.organization_id)).fetchone()
        if not existing:
            raise ServiceError("CONTACT_NOT_FOUND", "Contact was not found.")
        if not can_edit_owned(auth, existing["owner_user_id"]):
            raise ServiceError("FORBIDDEN", "You cannot edit this contact.")
        sets = ", ".join(f"{col} = ?" for col in cleaned) + ", updated_at = ?"
        conn.execute(f"UPDATE contacts SET {sets} WHERE id = ? AND organization_id = ?",
                     [*cleaned.values(), now(), contact_id, auth.organization_id])
        _audit(conn, auth, "contact", contact_id, "contact.updated", {"fields": list(cleaned)})


def delete_contact(auth: Auth, contact_id: str) -> None:
    with tx() as conn:
        existing = conn.execute("SELECT owner_user_id FROM contacts WHERE id=? AND organization_id=?",
                                (contact_id, auth.organization_id)).fetchone()
        if not existing:
            raise ServiceError("CONTACT_NOT_FOUND", "Contact was not found.")
        if not can_edit_owned(auth, existing["owner_user_id"]):
            raise ServiceError("FORBIDDEN", "You cannot delete this contact.")
        _audit(conn, auth, "contact", contact_id, "contact.deleted")
        conn.execute("DELETE FROM contacts WHERE id=? AND organization_id=?", (contact_id, auth.organization_id))


def link_company(auth: Auth, contact_id: str, company_id: str, *, relationship_title: str | None = None,
                 is_primary: bool = False) -> None:
    title = _clean(relationship_title, max_len=120, label="Relationship title")
    with tx() as conn:
        contact = conn.execute("SELECT owner_user_id FROM contacts WHERE id=? AND organization_id=?",
                               (contact_id, auth.organization_id)).fetchone()
        company = conn.execute("SELECT 1 FROM companies WHERE id=? AND organization_id=?",
                               (company_id, auth.organization_id)).fetchone()
        if not contact or not company:
            raise ServiceError("RELATIONSHIP_RECORD_NOT_FOUND",
                               "The contact or company was not found in this organization.")
        if not can_manage_relationships(auth, contact["owner_user_id"]):
            raise ServiceError("FORBIDDEN", "You cannot change this contact's company relationships.")
        conn.execute(
            "INSERT INTO contact_companies (organization_id, contact_id, company_id, relationship_title, is_primary, created_at)"
            " VALUES (?,?,?,?,?,?)"
            " ON CONFLICT (organization_id, contact_id, company_id)"
            " DO UPDATE SET relationship_title = excluded.relationship_title, is_primary = excluded.is_primary",
            (auth.organization_id, contact_id, company_id, title, int(is_primary), now()))
        if is_primary:
            conn.execute("UPDATE contact_companies SET is_primary = 0 WHERE organization_id = ? AND contact_id = ?"
                         " AND company_id <> ?", (auth.organization_id, contact_id, company_id))
        _audit(conn, auth, "contact", contact_id, "contact.company_linked", {"companyId": company_id})


def unlink_company(auth: Auth, contact_id: str, company_id: str) -> None:
    with tx() as conn:
        contact = conn.execute("SELECT owner_user_id FROM contacts WHERE id=? AND organization_id=?",
                               (contact_id, auth.organization_id)).fetchone()
        if not contact:
            raise ServiceError("CONTACT_NOT_FOUND", "Contact was not found.")
        if not can_manage_relationships(auth, contact["owner_user_id"]):
            raise ServiceError("FORBIDDEN", "You cannot change this contact's company relationships.")
        removed = conn.execute(
            "DELETE FROM contact_companies WHERE organization_id=? AND contact_id=? AND company_id=?",
            (auth.organization_id, contact_id, company_id)).rowcount
        if not removed:
            raise ServiceError("RELATIONSHIP_NOT_FOUND", "The relationship was not found.")
        _audit(conn, auth, "contact", contact_id, "contact.company_unlinked", {"companyId": company_id})


# --------------------------------------------------------------------------
# Audit log (read-only, managers and admins)
# --------------------------------------------------------------------------
def list_audit(auth: Auth, limit: int = 200) -> list[dict[str, Any]]:
    require_roles(auth, "crm_admin", "sales_manager")
    with tx() as conn:
        rows = conn.execute(
            "SELECT a.occurred_at, u.full_name AS actor, a.entity_type, a.action, a.metadata"
            " FROM audit_events a LEFT JOIN users u ON u.id = a.actor_user_id"
            " WHERE a.organization_id = ? ORDER BY a.occurred_at DESC LIMIT ?",
            (auth.organization_id, max(1, min(limit, 1000)))).fetchall()
    return [dict(r) for r in rows]
