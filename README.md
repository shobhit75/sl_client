# ClientSphere (Streamlit edition)

A single-process Streamlit port of [ClientSphere](https://github.com/shobhit75/ClientSphere), the CRM / sales pipeline platform. The original runs as a Next.js UI, an Express API, a FastAPI service, PostgreSQL and Redis. This version collapses that into one Python app backed by SQLite, with the same data model, roles and rules.

## Run it

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

On first launch (no users yet) the app shows a one-time **Set up your workspace** screen to create the organization and its first administrator. To skip that screen, set these as environment variables or in `.streamlit/secrets.toml` (see `secrets.toml.example`):

`BOOTSTRAP_ORG_NAME`, `BOOTSTRAP_ORG_SLUG`, `BOOTSTRAP_ADMIN_NAME`, `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD` (14+ characters).

The database file defaults to `clientsphere.db`; override with `CLIENTSPHERE_DB`.

## What was ported

| Original | Streamlit edition |
|---|---|
| Next.js UI (leads, contacts, companies) | Tabs in `app.py` |
| Express routes + auth middleware | `services.py` (validation, org scoping, roles, audit events) |
| PostgreSQL migrations | `db.py` (SQLite schema; same tables/constraints for the ported entities) |
| FastAPI `/v1/sales/summary` | `metrics.py` + **Insights** tab (same formulas and assumptions) |
| `db:seed` bootstrap admin | `bootstrap_admin()` via setup screen or env/secrets |

Behavior preserved: every record is scoped to an organization; roles (`crm_admin`, `sales_manager`, `sales_rep`, `marketing`, `support`) are resolved server-side and re-verified on every rerun; sales reps can only edit leads/contacts they own; only admins/managers reassign leads; contacts can link to multiple companies with one primary; lead email uniqueness is case-insensitive per organization; every write records an audit event; self-registration is disabled.

Additions: lead/contact/company search, edit and delete (with confirmation), a team tab (admin adds members), and an audit log tab (admin/manager).

## Mail automation

The **Mail automation** tab schedules one-off or recurring (daily, weekly, monthly, yearly) email from a user's own Gmail account. Adapted from the standalone Gmail reminder app.

- Each user connects a Gmail address and a Google app password (2-step verification required). Credentials are verified, then the password is stored AES-256-GCM encrypted; it is never shown again.
- A background thread (started once per process, every 30 s) sends due mail. Rows are claimed with a compare-and-set update so overlapping runs never double-send. Recurring mail advances to the next future occurrence counted from the first send time (no month-end drift, no catch-up bursts after downtime).
- Failures retry with backoff (2, 4, 8 ... minutes, max 60) up to `MAIL_MAX_ATTEMPTS` (default 5), then show as failed; users can re-queue or cancel. Every attempt is kept in a history list. Delivery is at-least-once.
- Admins/managers see all schedules in the organization; others see their own. Support users cannot send. Changes are written to the audit log.
- Messages are plain text; times are entered in a chosen time zone and stored in UTC.

Configuration (environment variables or `.streamlit/secrets.toml`): `MAIL_ENCRYPTION_KEY` (required, 32 bytes as 64 hex characters or base64; generate with `python -c "import secrets; print(secrets.token_hex(32))"`), plus optional `MAIL_SCHEDULER_ENABLED`, `MAIL_SCHEDULER_INTERVAL_SECONDS`, `MAIL_MAX_ATTEMPTS`. Without a key the tab explains that mail is not configured. Keep the key in your secret manager, not in the repository; changing it invalidates stored app passwords. On hosts that sleep idle apps (for example Streamlit Community Cloud) the scheduler only runs while the app is awake.

## Not ported

Opportunities, pipelines/stages, activities and Redis jobs exist in the original schema but have no routes or UI there either, so they are not included. Sessions use Streamlit session state (signing out or closing the tab ends them) rather than JWT cookies. SQLite suits a single instance; for multi-user hosting, point `db.py` at a managed database.

## Tests

```bash
pytest
```

Covers lead/contact/company rules, role permissions, cross-organization isolation, auth, and the sales-metrics formulas (including the original service's expected values).
