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
from datetime import datetime, timezone
from typing import Any

import bcrypt

import db
import mailer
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


# --------------------------------------------------------------------------
# Mail automation
# --------------------------------------------------------------------------
MAIL_SENDER_ROLES = ("crm_admin", "sales_manager", "sales_rep", "marketing")
MAX_RECIPIENTS = 50


def _can_manage_mail(auth: Auth, owner_user_id: str) -> bool:
    return auth.role in ("crm_admin", "sales_manager") or auth.user_id == owner_user_id


def _mail_row(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    item["recipients"] = json.loads(item["recipients"])
    return item


def get_mail_account(auth: Auth) -> dict[str, Any]:
    """Connection status for the current user. The app password is never returned."""
    with tx() as conn:
        row = conn.execute("SELECT smtp_email, updated_at FROM mail_accounts WHERE organization_id = ? AND user_id = ?",
                           (auth.organization_id, auth.user_id)).fetchone()
    return {"configured": mailer.is_configured(), "connected": row is not None,
            "email": row["smtp_email"] if row else None, "updated_at": row["updated_at"] if row else None}


def connect_mail_account(auth: Auth, *, email: str, app_password: str) -> None:
    require_roles(auth, *MAIL_SENDER_ROLES)
    if not mailer.is_configured():
        raise ServiceError("MAIL_NOT_CONFIGURED", "Mail automation is not configured on this server.")
    address = (_email(email) or "").lower()
    if not address:
        raise ServiceError("VALIDATION_ERROR", "Gmail address is required.")
    password = re.sub(r"\s+", "", app_password or "")
    if not 8 <= len(password) <= 64:
        raise ServiceError("VALIDATION_ERROR", "Enter the 16-character Google app password.")
    try:
        mailer.make_transport(address, password).verify()
    except Exception:
        raise ServiceError("SMTP_REJECTED", "Gmail rejected these credentials. Use an app password "
                                            "with 2-step verification enabled.") from None
    stamp = now()
    with tx() as conn:
        conn.execute(
            "INSERT INTO mail_accounts (organization_id, user_id, smtp_email, encrypted_app_password, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?) ON CONFLICT (organization_id, user_id) DO UPDATE SET"
            " smtp_email = excluded.smtp_email, encrypted_app_password = excluded.encrypted_app_password,"
            " updated_at = excluded.updated_at",
            (auth.organization_id, auth.user_id, address, mailer.encrypt_secret(password), stamp, stamp))
        _audit(conn, auth, "mail_account", auth.user_id, "mail_account.connected", {"email": address})


def disconnect_mail_account(auth: Auth) -> None:
    with tx() as conn:
        conn.execute("DELETE FROM mail_accounts WHERE organization_id = ? AND user_id = ?",
                     (auth.organization_id, auth.user_id))
        _audit(conn, auth, "mail_account", auth.user_id, "mail_account.disconnected")


def parse_recipients(value: str | list[str]) -> list[str]:
    parts = re.split(r"[\s,;]+", value) if isinstance(value, str) else list(value)
    seen: dict[str, None] = {}
    for part in parts:
        part = part.strip().lower()
        if not part:
            continue
        if len(part) > 255 or not EMAIL_RE.match(part):
            raise ServiceError("VALIDATION_ERROR", f"'{part}' is not a valid email address.")
        seen[part] = None
    if not seen:
        raise ServiceError("VALIDATION_ERROR", "Add at least one recipient.")
    if len(seen) > MAX_RECIPIENTS:
        raise ServiceError("VALIDATION_ERROR", f"At most {MAX_RECIPIENTS} recipients are allowed.")
    return list(seen)


def create_mail_schedule(auth: Auth, *, subject: str, body: str, recipients: str | list[str],
                         scheduled_at: datetime, recurrence: str = "none",
                         recurrence_ends_at: datetime | None = None) -> str:
    require_roles(auth, *MAIL_SENDER_ROLES)
    subject = _clean(subject, max_len=255, required=True, label="Subject")  # type: ignore[assignment]
    body = _clean(body, max_len=20_000, required=True, label="Message")  # type: ignore[assignment]
    people = parse_recipients(recipients)
    if recurrence not in mailer.RECURRENCES:
        raise ServiceError("VALIDATION_ERROR", "Choose a valid recurrence.")
    if scheduled_at.tzinfo is None:
        raise ServiceError("VALIDATION_ERROR", "The send time needs a time zone.")
    if recurrence_ends_at is not None:
        if recurrence == "none":
            raise ServiceError("VALIDATION_ERROR", "An end date needs a recurrence.")
        if recurrence_ends_at <= scheduled_at:
            raise ServiceError("VALIDATION_ERROR", "The end date must be after the first send.")
    with tx() as conn:
        if conn.execute("SELECT 1 FROM mail_accounts WHERE organization_id = ? AND user_id = ?",
                        (auth.organization_id, auth.user_id)).fetchone() is None:
            raise ServiceError("NO_MAIL_ACCOUNT", "Connect your Gmail account before scheduling mail.")
        schedule_id, stamp, first = new_id(), now(), mailer.iso(scheduled_at)
        conn.execute(
            "INSERT INTO mail_schedules (id, organization_id, owner_user_id, subject, body, recipients, recurrence,"
            " recurrence_ends_at, anchor_at, next_run_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (schedule_id, auth.organization_id, auth.user_id, subject, body, json.dumps(people), recurrence,
             mailer.iso(recurrence_ends_at) if recurrence_ends_at else None, first, first, stamp, stamp))
        _audit(conn, auth, "mail_schedule", schedule_id, "mail_schedule.created",
               {"recurrence": recurrence, "recipient_count": len(people)})
    return schedule_id


def list_mail_schedules(auth: Auth) -> list[dict[str, Any]]:
    """Admins and managers see the whole organization; everyone else sees their own schedules."""
    sql = "SELECT * FROM mail_schedules WHERE organization_id = ?"
    params: list[Any] = [auth.organization_id]
    if auth.role not in ("crm_admin", "sales_manager"):
        sql += " AND owner_user_id = ?"
        params.append(auth.user_id)
    with tx() as conn:
        return [_mail_row(r) for r in conn.execute(sql + " ORDER BY created_at DESC LIMIT 200", params)]


def _owned_schedule(conn: sqlite3.Connection, auth: Auth, schedule_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM mail_schedules WHERE id = ? AND organization_id = ?",
                       (schedule_id, auth.organization_id)).fetchone()
    if row is None or not _can_manage_mail(auth, row["owner_user_id"]):
        raise ServiceError("SCHEDULE_NOT_FOUND", "Schedule was not found.")
    return row


def cancel_mail_schedule(auth: Auth, schedule_id: str) -> None:
    with tx() as conn:
        _owned_schedule(conn, auth, schedule_id)
        cur = conn.execute("UPDATE mail_schedules SET status = 'cancelled', locked_at = NULL, updated_at = ?"
                           " WHERE id = ? AND status IN ('scheduled','processing','failed')", (now(), schedule_id))
        if cur.rowcount == 0:
            raise ServiceError("NOT_CANCELLABLE", "This schedule has already finished.")
        _audit(conn, auth, "mail_schedule", schedule_id, "mail_schedule.cancelled")


def retry_mail_schedule(auth: Auth, schedule_id: str) -> None:
    """Re-queue a failed or pending schedule so the next scheduler tick sends it."""
    with tx() as conn:
        _owned_schedule(conn, auth, schedule_id)
        cur = conn.execute("UPDATE mail_schedules SET status = 'scheduled', attempts = 0, next_run_at = ?, updated_at = ?"
                           " WHERE id = ? AND status IN ('scheduled','failed')",
                           (mailer.iso(datetime.now(timezone.utc)), now(), schedule_id))
        if cur.rowcount == 0:
            raise ServiceError("NOT_RETRYABLE", "Only pending or failed schedules can be retried.")
        _audit(conn, auth, "mail_schedule", schedule_id, "mail_schedule.retried")


def mail_schedule_log(auth: Auth, schedule_id: str) -> list[dict[str, Any]]:
    with tx() as conn:
        _owned_schedule(conn, auth, schedule_id)
        return [dict(r) for r in conn.execute(
            "SELECT outcome, message_id, error, attempted_at FROM mail_send_log WHERE schedule_id = ?"
            " ORDER BY attempted_at DESC LIMIT 50", (schedule_id,))]
