# CP-20: tenant onboarding from a template

How to use it is in [`../control_plane.md`](../control_plane.md) §9. This
note records the audit that preceded it and why it is built this way.

## Audit of the control plane

Setting up a tenant took one API call per grant, by hand, plus separate
work in Keycloak's console. Nothing checked the result, and a mistake
halfway left a partial tenant. The audit also turned up these bugs, all
fixed with CP-20:

| Problem | Effect | Fix |
| --- | --- | --- |
| The tenant page passed a closure from a Server to a Client Component | Every `/tenants/<id>` page crashed, so tenants couldn't be inspected or deprovisioned in the panel | Pass a bound Server Action |
| The audit export asked for 2000 rows; the API allows 500 | Every export failed | Follow `next_cursor` |
| `GET /operators/roles` read one page of tuples | Operators past OpenFGA's first page weren't listed | Read every page |
| OpenFGA and Redis connections closed before running jobs drained | Migrations in flight at shutdown failed | Drain jobs first |
| `--font-sans` was defined as itself | The panel rendered in the browser's serif font | Point it at Geist |

Fixed in a second pass:

- The Operators screen listed only the first 100 operators. It pages now.
- A failed migration job stored the raw exception text, which can name
  internal hosts. Both kinds of job share `errors.public_message()`.
- Whoever created a tenant with `POST /tenants` got no role on it. They
  become its admin, but only if that call created it.
- Deprovisioning left the tenant's Keycloak groups and roles behind.

Left as it is: jobs run in the API process, as migrations do. A crash can
interrupt an onboarding, which a merge then completes.

## Structure

```
text ──document──> data ──template──> TenantTemplate ──planner──> plan ──provisioner──> result
      safe parsing       schema, offline checks        live lookups      writes, rollback
```

`TenantManager`, `Authz` and `JobRunner` do the work, as for every other
route. New are a small Keycloak admin client (`clients/keycloak.py`) and
an offline tuple check (`core/tuple_rules.py`), both usable outside the
control plane.

## Decisions

- **One YAML file, not a set of CSVs.** Groups, roles and conditions are
  nested and refer to each other. JSON goes through the same parser, so it
  gets the same checks and line numbers.
- **No model in the template.** Models are code, and the next migration
  would replace a per-tenant one.
- **Undo rather than resume.** Keycloak and OpenFGA share no transaction.
  Undoing only what a run created leaves nothing to reason about after a
  failure. A `merge` is idempotent, which covers an interrupted run.
- **Keycloak before OpenFGA, operators and invites last.** An interrupted
  run leaves accounts that can do nothing, not access nobody verified.
- **Names are prefixed per tenant in a shared realm**, and marked with a
  `py_authz_tenant` attribute. A group or role without the marker is
  refused: subgroups inherit their parent's roles, so adopting an existing
  `/acme` could grant far more than the template says.
- **Permissions are checked before lookups**, so a preview can't be used
  to find out which accounts exist.
- **Keycloak changes are recorded in the job result**, since `audit_logs`
  holds only OpenFGA decisions and grants.
