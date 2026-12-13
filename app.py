"""ClientSphere - Streamlit edition.

Run with:  streamlit run app.py
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import Callable
from zoneinfo import ZoneInfo, available_timezones

import pandas as pd
import streamlit as st

import db
import mailer
import metrics
import services
from services import Auth, ServiceError

st.set_page_config(page_title="ClientSphere", page_icon=":material/hub:", layout="wide")

STATUS_LABELS = {"new": "New", "contacted": "Contacted", "qualified": "Qualified",
                 "unqualified": "Unqualified", "converted": "Converted"}
ROLE_LABELS = {role: role.replace("_", " ").title() for role in db.ROLES}


# --------------------------------------------------------------------------
# Startup
# --------------------------------------------------------------------------
@st.cache_resource
def _init() -> bool:
    db.init_db()
    return True


def _setting(name: str) -> str | None:
    """Read a bootstrap value from the environment, then from Streamlit secrets."""
    value = os.getenv(name)
    if value:
        return value
    try:
        return st.secrets.get(name)  # type: ignore[no-any-return]
    except Exception:  # no secrets.toml present
        return None


def _bootstrap_from_settings() -> None:
    """Equivalent of `npm run db:seed`: provision the first admin from configuration."""
    if services.has_users():
        return
    keys = ("BOOTSTRAP_ORG_NAME", "BOOTSTRAP_ORG_SLUG", "BOOTSTRAP_ADMIN_NAME",
            "BOOTSTRAP_ADMIN_EMAIL", "BOOTSTRAP_ADMIN_PASSWORD")
    values = [_setting(k) for k in keys]
    if all(values):
        try:
            services.bootstrap_admin(*values)  # type: ignore[arg-type]
        except ServiceError as exc:
            st.error(exc.message)


@st.cache_resource
def _start_mail() -> bool:
    """Configure mail automation once per process and start its background scheduler."""
    try:
        mailer.configure(_setting("MAIL_ENCRYPTION_KEY"), int(_setting("MAIL_MAX_ATTEMPTS") or 5))
    except ValueError as exc:
        st.error(str(exc))
        return False
    if mailer.is_configured() and (_setting("MAIL_SCHEDULER_ENABLED") or "true").lower() != "false":
        mailer.start_scheduler(int(_setting("MAIL_SCHEDULER_INTERVAL_SECONDS") or 30))
    return mailer.is_configured()


_init()
_bootstrap_from_settings()
_start_mail()


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------
def flash(message: str, kind: str = "success") -> None:
    st.session_state["_flash"] = (kind, message)


def show_flash() -> None:
    item = st.session_state.pop("_flash", None)
    if item:
        kind, message = item
        (st.error if kind == "error" else st.success)(message)


def attempt(action: Callable[[], object], success: str, *, rerun: bool = True) -> bool:
    """Run a service call, surfacing ServiceError messages in the UI."""
    try:
        action()
    except ServiceError as exc:
        st.error(exc.message)
        return False
    flash(success)
    if rerun:
        st.rerun()
    return True


def lead_label(lead: dict) -> str:
    company = f" - {lead['company_name']}" if lead.get("company_name") else ""
    return f"{lead['first_name']} {lead['last_name']}{company}"


def contact_label(contact: dict) -> str:
    return f"{contact['first_name']} {contact['last_name']}"


# --------------------------------------------------------------------------
# Authentication screens
# --------------------------------------------------------------------------
def first_run_screen() -> None:
    _, middle, _ = st.columns([1, 2, 1])
    with middle:
        st.caption("CLIENTSPHERE")
        st.title("Set up your workspace")
        st.write("No accounts exist yet. Create the organization and its first administrator. "
                 "After this, accounts are provisioned by administrators; self-registration stays disabled.")
        with st.form("first_run"):
            org = st.text_input("Organization name")
            slug = st.text_input("Organization slug", help="Lowercase identifier, e.g. acme-corp")
            name = st.text_input("Administrator name")
            email = st.text_input("Administrator email")
            password = st.text_input("Password (14+ characters)", type="password")
            if st.form_submit_button("Create workspace", type="primary", width="stretch"):
                try:
                    services.bootstrap_admin(org, slug, name, email, password)
                except ServiceError as exc:
                    st.error(exc.message)
                else:
                    flash("Workspace created. Sign in with the administrator account.")
                    st.rerun()


def login_screen() -> None:
    _, middle, _ = st.columns([1, 2, 1])
    with middle:
        st.caption("CLIENTSPHERE")
        st.title("Welcome back")
        st.write("Sign in to your organization workspace.")
        show_flash()
        with st.form("login"):
            email = st.text_input("Work email")
            password = st.text_input("Password", type="password")
            if st.form_submit_button("Sign in", type="primary", width="stretch"):
                try:
                    st.session_state["auth"] = services.authenticate(email, password)
                except ServiceError as exc:
                    st.error(exc.message)
                else:
                    st.rerun()
        st.caption("Accounts are provisioned by your CRM administrator. Public self-registration is disabled.")


# --------------------------------------------------------------------------
# Sections
# --------------------------------------------------------------------------
def leads_tab(auth: Auth) -> None:
    members = {m["id"]: m["full_name"] for m in services.list_members(auth)}
    left, right = st.columns([3, 1])
    status = left.selectbox("Status", ["all", *db.LEAD_STATUSES], format_func=lambda s: "All statuses"
                            if s == "all" else STATUS_LABELS[s], key="lead_filter")
    search = right.text_input("Search", key="lead_search", placeholder="Name, email or company")
    leads = services.list_leads(auth, None if status == "all" else status, search)

    if leads:
        frame = pd.DataFrame([{
            "Name": f"{l['first_name']} {l['last_name']}", "Company": l["company_name"] or "",
            "Email": l["email"] or "", "Status": STATUS_LABELS[l["status"]], "Score": l["score"],
            "Owner": members.get(l["owner_user_id"], ""), "Source": l["source"],
            "Created": l["created_at"][:10],
        } for l in leads])
        st.dataframe(frame, hide_index=True, width="stretch")
    else:
        st.info("No leads match this view yet.")

    add_col, edit_col = st.columns(2)
    with add_col, st.container(border=True):
        st.subheader("Add a lead")
        st.caption("New records are assigned to your account.")
        if auth.role not in ("crm_admin", "sales_manager", "sales_rep", "marketing"):
            st.info("Your role cannot create leads.")
        else:
            with st.form("add_lead", clear_on_submit=True):
                first = st.text_input("First name")
                last = st.text_input("Last name")
                email = st.text_input("Email")
                company = st.text_input("Company")
                title = st.text_input("Job title")
                if st.form_submit_button("Create lead", type="primary"):
                    attempt(lambda: services.create_lead(auth, first_name=first, last_name=last, email=email,
                                                         company_name=company, job_title=title), "Lead created.")

    with edit_col, st.container(border=True):
        st.subheader("Update a lead")
        if not leads:
            st.caption("Create a lead to edit it here.")
            return
        lead = st.selectbox("Lead", leads, format_func=lead_label, key="edit_lead")
        editable = services.can_edit_owned(auth, lead["owner_user_id"])
        if not editable:
            st.caption("You can view this lead but not edit it.")
        new_status = st.selectbox("Status", db.LEAD_STATUSES, index=db.LEAD_STATUSES.index(lead["status"]),
                                  format_func=lambda s: STATUS_LABELS[s], key=f"status_{lead['id']}",
                                  disabled=not editable)
        new_owner = lead["owner_user_id"]
        if auth.role in ("crm_admin", "sales_manager"):
            ids = list(members)
            new_owner = st.selectbox("Owner", ids, index=ids.index(lead["owner_user_id"])
                                     if lead["owner_user_id"] in ids else 0,
                                     format_func=lambda i: members[i], key=f"owner_{lead['id']}")
        save, delete = st.columns(2)
        if save.button("Save changes", disabled=not editable, width="stretch", key=f"save_{lead['id']}"):
            changes = {}
            if new_status != lead["status"]:
                changes["status"] = new_status
            if new_owner != lead["owner_user_id"]:
                changes["owner_user_id"] = new_owner
            if not changes:
                st.info("Nothing to change.")
            else:
                attempt(lambda: services.update_lead(auth, lead["id"], **changes), "Lead updated.")
        confirm = st.checkbox("Confirm delete", key=f"confirm_lead_{lead['id']}", disabled=not editable)
        if delete.button("Delete", disabled=not (editable and confirm), width="stretch",
                         key=f"del_{lead['id']}"):
            attempt(lambda: services.delete_lead(auth, lead["id"]), "Lead deleted.")


def contacts_tab(auth: Auth) -> None:
    search = st.text_input("Search contacts", key="contact_search", placeholder="Name or email")
    contacts = services.list_contacts(auth, search)
    companies = services.list_companies(auth)

    if contacts:
        frame = pd.DataFrame([{
            "Name": contact_label(c), "Job title": c["job_title"] or "", "Email": c["email"] or "",
            "Phone": c["phone"] or "",
            "Companies": ", ".join(co["name"] + (" (primary)" if co["is_primary"] else "") for co in c["companies"]),
        } for c in contacts])
        st.dataframe(frame, hide_index=True, width="stretch")
    else:
        st.info("No contacts have been added yet.")

    add_col, manage_col = st.columns(2)
    with add_col, st.container(border=True):
        st.subheader("Add a contact")
        st.caption("Select more than one company to create multiple relationships. The first is primary.")
        if not companies:
            st.warning("Create a company first, then link it to a contact.")
        with st.form("add_contact", clear_on_submit=True):
            first = st.text_input("First name")
            last = st.text_input("Last name")
            email = st.text_input("Email")
            phone = st.text_input("Phone")
            title = st.text_input("Job title")
            picked = st.multiselect("Associated companies", companies, format_func=lambda c: c["name"])
            if st.form_submit_button("Create contact", type="primary"):
                attempt(lambda: services.create_contact(
                    auth, first_name=first, last_name=last, email=email, phone=phone, job_title=title,
                    company_ids=[c["id"] for c in picked]), "Contact created.")

    with manage_col, st.container(border=True):
        st.subheader("Manage a contact")
        if not contacts:
            st.caption("Create a contact to manage it here.")
            return
        contact = st.selectbox("Contact", contacts, format_func=contact_label, key="manage_contact")
        can_edit = services.can_edit_owned(auth, contact["owner_user_id"])
        can_link = services.can_manage_relationships(auth, contact["owner_user_id"])

        with st.expander("Edit details", expanded=False):
            with st.form(f"edit_contact_{contact['id']}"):
                first = st.text_input("First name", contact["first_name"])
                last = st.text_input("Last name", contact["last_name"])
                email = st.text_input("Email", contact["email"] or "")
                phone = st.text_input("Phone", contact["phone"] or "")
                title = st.text_input("Job title", contact["job_title"] or "")
                if st.form_submit_button("Save details", disabled=not can_edit):
                    attempt(lambda: services.update_contact(
                        auth, contact["id"], first_name=first, last_name=last, email=email, phone=phone,
                        job_title=title), "Contact updated.")

        with st.expander("Company relationships", expanded=True):
            for co in contact["companies"]:
                row, button = st.columns([4, 1])
                row.write(f"{co['name']}" + (" - primary" if co["is_primary"] else "")
                          + (f" ({co['relationship_title']})" if co["relationship_title"] else ""))
                if button.button("Unlink", key=f"unlink_{contact['id']}_{co['id']}", disabled=not can_link):
                    attempt(lambda co=co: services.unlink_company(auth, contact["id"], co["id"]),
                            "Relationship removed.")
            if not contact["companies"]:
                st.caption("No company relationships.")
            if companies:
                with st.form(f"link_{contact['id']}", clear_on_submit=True):
                    company = st.selectbox("Company", companies, format_func=lambda c: c["name"])
                    rel_title = st.text_input("Relationship title", placeholder="e.g. Decision maker")
                    primary = st.checkbox("Primary company")
                    if st.form_submit_button("Link company", disabled=not can_link):
                        attempt(lambda: services.link_company(
                            auth, contact["id"], company["id"], relationship_title=rel_title, is_primary=primary),
                            "Company linked.")

        confirm = st.checkbox("Confirm delete", key=f"confirm_contact_{contact['id']}", disabled=not can_edit)
        if st.button("Delete contact", disabled=not (can_edit and confirm), key=f"del_contact_{contact['id']}"):
            attempt(lambda: services.delete_contact(auth, contact["id"]), "Contact deleted.")


def companies_tab(auth: Auth) -> None:
    search = st.text_input("Search companies", key="company_search", placeholder="Name or industry")
    companies = services.list_companies(auth, search)
    if companies:
        st.dataframe(pd.DataFrame([{
            "Company": c["name"], "Industry": c["industry"] or "", "Website": c["website"] or "",
            "Phone": c["phone"] or "", "Contacts": c["contact_count"],
        } for c in companies]), hide_index=True, width="stretch",
            column_config={"Website": st.column_config.LinkColumn("Website")})
    else:
        st.info("No companies have been added yet.")

    can_write = auth.role in ("crm_admin", "sales_manager", "marketing")
    add_col, edit_col = st.columns(2)
    with add_col, st.container(border=True):
        st.subheader("Add a company")
        if not can_write:
            st.info("Your role cannot create companies.")
        else:
            with st.form("add_company", clear_on_submit=True):
                name = st.text_input("Company name")
                industry = st.text_input("Industry")
                website = st.text_input("Website", placeholder="https://example.com")
                phone = st.text_input("Phone")
                if st.form_submit_button("Create company", type="primary"):
                    attempt(lambda: services.create_company(auth, name=name, industry=industry, website=website,
                                                            phone=phone), "Company created.")

    with edit_col, st.container(border=True):
        st.subheader("Update a company")
        if not companies:
            st.caption("Create a company to edit it here.")
            return
        company = st.selectbox("Company", companies, format_func=lambda c: c["name"], key="edit_company")
        with st.form(f"edit_company_{company['id']}"):
            name = st.text_input("Company name", company["name"])
            industry = st.text_input("Industry", company["industry"] or "")
            website = st.text_input("Website", company["website"] or "")
            phone = st.text_input("Phone", company["phone"] or "")
            if st.form_submit_button("Save changes", disabled=not can_write):
                attempt(lambda: services.update_company(auth, company["id"], name=name, industry=industry,
                                                        website=website, phone=phone), "Company updated.")
        can_delete = auth.role in ("crm_admin", "sales_manager")
        confirm = st.checkbox("Confirm delete", key=f"confirm_company_{company['id']}", disabled=not can_delete)
        if st.button("Delete company", disabled=not (can_delete and confirm), key=f"del_company_{company['id']}"):
            attempt(lambda: services.delete_company(auth, company["id"]), "Company deleted.")


def insights_tab(auth: Auth) -> None:
    stats = services.lead_stats(auth)
    st.subheader("Lead funnel")
    if stats["total"]:
        st.bar_chart(pd.DataFrame({"Leads": [stats[s] for s in db.LEAD_STATUSES]},
                                  index=[STATUS_LABELS[s] for s in db.LEAD_STATUSES]))
    else:
        st.info("Add leads to see the funnel.")

    st.subheader("Sales summary")
    st.caption("Enter open opportunities to compute pipeline value and a probability-weighted forecast. "
               "Lead figures default to your current records.")
    opportunities = st.data_editor(
        pd.DataFrame({"amount": pd.Series(dtype="float"), "probability": pd.Series(dtype="float")}),
        num_rows="dynamic", width="stretch", key="opportunities",
        column_config={
            "amount": st.column_config.NumberColumn("Amount", min_value=0.0, format="$%.2f"),
            "probability": st.column_config.NumberColumn("Probability %", min_value=0.0, max_value=100.0),
        })
    c1, c2, c3 = st.columns(3)
    created = c1.number_input("Leads created", min_value=0, value=stats["total"], key="calc_created")
    qualified = c2.number_input("Leads qualified", min_value=0, value=stats["qualified"], key="calc_qualified")
    cycle = c3.number_input("Average sales cycle (days)", min_value=0.0, value=0.0, key="calc_cycle")
    rows = opportunities.dropna().to_dict("records")
    try:
        summary = metrics.sales_summary(rows, int(created), int(qualified), float(cycle))
    except ValueError as exc:
        st.error(str(exc))
        return
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Pipeline value", f"${summary.pipeline_value:,.2f}")
    m2.metric("Weighted forecast", f"${summary.weighted_forecast:,.2f}")
    m3.metric("Qualification rate", f"{summary.lead_qualification_rate:.2f}%")
    m4.metric("Sales cycle", f"{summary.sales_velocity_days:g} days")
    with st.expander("Assumptions"):
        for item in summary.assumptions:
            st.write("- " + item)


def team_tab(auth: Auth) -> None:
    members = services.list_members(auth)
    st.dataframe(pd.DataFrame([{
        "Name": m["full_name"], "Email": m["email"], "Role": ROLE_LABELS[m["role"]],
        "Active": bool(m["is_active"]),
    } for m in members]), hide_index=True, width="stretch")
    with st.container(border=True):
        st.subheader("Add a team member")
        with st.form("add_member", clear_on_submit=True):
            name = st.text_input("Full name")
            email = st.text_input("Work email")
            role = st.selectbox("Role", db.ROLES, format_func=lambda r: ROLE_LABELS[r], index=2)
            password = st.text_input("Temporary password (14+ characters)", type="password")
            if st.form_submit_button("Add member", type="primary"):
                attempt(lambda: services.create_member(auth, email=email, full_name=name, password=password,
                                                       role=role), "Team member added.")


def mail_tab(auth: Auth) -> None:
    account = services.get_mail_account(auth)
    if not account["configured"]:
        st.warning("The server has no MAIL_ENCRYPTION_KEY, so Gmail cannot be connected yet.")
    left, right = st.columns([3, 2], gap="large")

    with right:
        with st.container(border=True):
            st.subheader("Gmail sender")
            if account["connected"]:
                st.success(f"Connected as {account['email']}")
                if st.button("Disconnect Gmail"):
                    attempt(lambda: services.disconnect_mail_account(auth), "Gmail disconnected.")
            st.caption("Use a Google app password (requires 2-step verification). It is encrypted before it is stored.")
            with st.form("connect_gmail", clear_on_submit=True):
                address = st.text_input("Gmail address")
                password = st.text_input("App password", type="password")
                if st.form_submit_button("Update" if account["connected"] else "Connect", type="primary",
                                         disabled=not account["configured"]):
                    attempt(lambda: services.connect_mail_account(auth, email=address, app_password=password),
                            "Gmail connected.")

        with st.container(border=True):
            st.subheader("Schedule an email")
            with st.form("new_schedule", clear_on_submit=True):
                recipients = st.text_input("Recipients", placeholder="a@example.com, b@example.com")
                subject = st.text_input("Subject")
                body = st.text_area("Message", height=140)
                zone = st.selectbox("Time zone", sorted(available_timezones()),
                                    index=sorted(available_timezones()).index("UTC"))
                day = st.date_input("Send on")
                moment = st.time_input("Send at")
                repeat = st.selectbox("Repeat", mailer.RECURRENCES, format_func=lambda r: "One time" if r == "none" else r.title())
                ends = st.date_input("Stop repeating after (optional)", value=None)
                if st.form_submit_button("Schedule email", type="primary", disabled=not account["connected"]):
                    tz = ZoneInfo(zone)
                    first = datetime.combine(day, moment, tzinfo=tz)
                    last = datetime.combine(ends, moment, tzinfo=tz) if ends and repeat != "none" else None
                    attempt(lambda: services.create_mail_schedule(
                        auth, subject=subject, body=body, recipients=recipients, scheduled_at=first,
                        recurrence=repeat, recurrence_ends_at=last), "Email scheduled.")
            if not account["connected"]:
                st.caption("Connect Gmail above to enable scheduling.")

    with left:
        schedules = services.list_mail_schedules(auth)
        st.subheader("Scheduled mail")
        if not schedules:
            st.info("No scheduled mail yet.")
        for item in schedules:
            with st.container(border=True):
                st.markdown(f"**{item['subject']}**  \n{', '.join(item['recipients'])}")
                st.caption(f"{item['status'].upper()} · {'One time' if item['recurrence'] == 'none' else item['recurrence'].title()}"
                           f" · next/last due {item['next_run_at']} UTC · last sent {item['last_sent_at'] or '-'} UTC")
                if item["last_error"]:
                    st.error(f"Attempt {item['attempts']}: {item['last_error']}")
                a, b, c = st.columns(3)
                if item["status"] in ("scheduled", "failed") and a.button("Send now", key=f"retry_{item['id']}"):
                    attempt(lambda i=item: services.retry_mail_schedule(auth, i["id"]), "Queued for the next scheduler run.")
                if item["status"] in ("scheduled", "failed") and b.button("Cancel", key=f"cancel_{item['id']}"):
                    attempt(lambda i=item: services.cancel_mail_schedule(auth, i["id"]), "Schedule cancelled.")
                with c.popover("History"):
                    log = services.mail_schedule_log(auth, item["id"])
                    if not log:
                        st.write("No attempts yet.")
                    for entry in log:
                        st.write(f"{entry['attempted_at']} - {entry['outcome']}" + (f": {entry['error']}" if entry["error"] else ""))


def audit_tab(auth: Auth) -> None:
    events = services.list_audit(auth)
    if not events:
        st.info("No audit events recorded yet.")
        return
    st.dataframe(pd.DataFrame(events).rename(columns={
        "occurred_at": "When (UTC)", "actor": "Actor", "entity_type": "Entity", "action": "Action",
        "metadata": "Details"}), hide_index=True, width="stretch")


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def workspace(auth: Auth) -> None:
    with st.sidebar:
        st.caption("CLIENTSPHERE")
        st.markdown(f"**{auth.organization_name}**")
        st.write(auth.full_name)
        st.caption(ROLE_LABELS[auth.role])
        if st.button("Sign out", width="stretch"):
            st.session_state.clear()
            st.rerun()

    st.title("Sales workspace")
    st.caption("Manage prospect records, customer relationships and company accounts.")
    show_flash()

    stats = services.lead_stats(auth)
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Visible leads", stats["total"])
    m2.metric("Qualified", stats["qualified"])
    m3.metric("Converted", stats["converted"])
    m4.metric("New", stats["new"])

    sections: list[tuple[str, Callable[[Auth], None]]] = [
        ("Leads", leads_tab), ("Contacts", contacts_tab), ("Companies", companies_tab), ("Insights", insights_tab),
        ("Mail automation", mail_tab)]
    if auth.role == "crm_admin":
        sections.append(("Team", team_tab))
    if auth.role in ("crm_admin", "sales_manager"):
        sections.append(("Audit log", audit_tab))
    for tab, (_, render) in zip(st.tabs([name for name, _ in sections]), sections):
        with tab:
            render(auth)


def main() -> None:
    auth: Auth | None = st.session_state.get("auth")
    if auth is not None:
        # Membership and active flags are re-verified on every run, as the API did per request.
        auth = services.reload_auth(auth)
        if auth is None:
            st.session_state.clear()
            flash("Your session is no longer active. Sign in again.", "error")
            st.rerun()
        st.session_state["auth"] = auth
        workspace(auth)
    elif not services.has_users():
        first_run_screen()
    else:
        login_screen()


main()
