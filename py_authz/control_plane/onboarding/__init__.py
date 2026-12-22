"""
Tenant onboarding from a template (CP-20).

    text --parse--> TenantTemplate --plan--> OnboardingPlan --apply--> result

- `document`: untrusted YAML/JSON text -> plain data + line numbers.
- `template`: the template schema, its offline checks, and the starter
  template operators download.
- `planner`: compares a template with live state and says exactly what
  applying it would do. Reads only.
- `provisioner`: carries out a plan, undoing its own changes on failure.

Everything is written through the same classes the other routes use
(`TenantManager`, `Authz`); only Keycloak needed a new client.
"""
