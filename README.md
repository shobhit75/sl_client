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

## Not ported

Opportunities, pipelines/stages, activities and Redis jobs exist in the original schema but have no routes or UI there either, so they are not included. Sessions use Streamlit session state (signing out or closing the tab ends them) rather than JWT cookies. SQLite suits a single instance; for multi-user hosting, point `db.py` at a managed database.

## Tests

```bash
pytest
```

Covers lead/contact/company rules, role permissions, cross-organization isolation, auth, and the sales-metrics formulas (including the original service's expected values).
