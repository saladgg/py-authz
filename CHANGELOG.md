# CHANGELOG

Breaking changes and upgrade steps for each release are collected in
[`docs/upgrading.md`](docs/upgrading.md).

<!-- version list -->

## v2.5.0 (2027-01-01)

### Bug Fixes

- Keep revoked access out of the cache and limit request bodies
  ([#34](https://github.com/saladgg/py-authz/pull/34),
  [`6a141aa`](https://github.com/saladgg/py-authz/commit/6a141aa3a6c0578d893861f0063c32bcae399c22))

- **panel**: Time out a hanging API and refresh tokens once
  ([#34](https://github.com/saladgg/py-authz/pull/34),
  [`6a141aa`](https://github.com/saladgg/py-authz/commit/6a141aa3a6c0578d893861f0063c32bcae399c22))

### Features

- Batch bulk checks and refuse overlapping migrations
  ([#34](https://github.com/saladgg/py-authz/pull/34),
  [`6a141aa`](https://github.com/saladgg/py-authz/commit/6a141aa3a6c0578d893861f0063c32bcae399c22))

- Limit control-plane requests and ride out Redis and IdP outages
  ([#34](https://github.com/saladgg/py-authz/pull/34),
  [`6a141aa`](https://github.com/saladgg/py-authz/commit/6a141aa3a6c0578d893861f0063c32bcae399c22))

- **keycloak**: Require two-factor sign-in in the dev realm
  ([#34](https://github.com/saladgg/py-authz/pull/34),
  [`6a141aa`](https://github.com/saladgg/py-authz/commit/6a141aa3a6c0578d893861f0063c32bcae399c22))

- **panel**: Refresh the control panel's design and add a demo stack
  ([#34](https://github.com/saladgg/py-authz/pull/34),
  [`6a141aa`](https://github.com/saladgg/py-authz/commit/6a141aa3a6c0578d893861f0063c32bcae399c22))

### Performance Improvements

- **panel**: Keep operator and service-account names for a minute
  ([#34](https://github.com/saladgg/py-authz/pull/34),
  [`6a141aa`](https://github.com/saladgg/py-authz/commit/6a141aa3a6c0578d893861f0063c32bcae399c22))


## v2.4.0 (2026-12-22)

### Bug Fixes

- **deps**: Bump django to 6.1.4 for seven security advisories
  ([#33](https://github.com/saladgg/py-authz/pull/33),
  [`5e7d2ed`](https://github.com/saladgg/py-authz/commit/5e7d2eda6e8d3c7aa957325229d49813f37975ef))

### Features

- **control-plane**: Onboard tenants from a template (CP-20)
  ([#33](https://github.com/saladgg/py-authz/pull/33),
  [`5e7d2ed`](https://github.com/saladgg/py-authz/commit/5e7d2eda6e8d3c7aa957325229d49813f37975ef))

- **keycloak**: Style the sign-in pages like the control panel
  ([#33](https://github.com/saladgg/py-authz/pull/33),
  [`5e7d2ed`](https://github.com/saladgg/py-authz/commit/5e7d2eda6e8d3c7aa957325229d49813f37975ef))


## v2.3.0 (2026-12-02)

### Chores

- **env**: Bring .env.example up to date with batch 5
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

### Documentation

- Batch 5 status stamps, OpenFGA auth, shared pool, model pinning, images, upgrading notes
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- **todos**: Round 3 backlogs 10-13 fully shipped
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

### Features

- Consistency, ListUsers, BatchCheck and ReadChanges; bulk_enforce via batch-check in input order
  (DX3-19) ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- Optional OpenTelemetry tracing extra with OpenFGA trace propagation (DX3-20)
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- Shared OpenFGAConnection, OpenFGA auth, ModelLifecycle and per-tenant model pinning
  (ARCH3-11/12/13, SEC3-5) ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- **adapters**: Django, DRF, Flask and ASGI adapters (DX3-18)
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- **audit**: Batched retention via PostgresAuditQuery.purge and `py-authz audit purge` (DX3-22)
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- **cli**: DSL output, py-authz test/check/diff for model tooling (DX3-21)
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- **control-plane**: One shared Postgres pool for every store and the audit writer (REL3-14)
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- **control-plane,panel**: OpenAPI response models, generated panel types, reads off Server Actions
  (ARCH3-18) ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- **docker**: Reference images for the control plane and panel; OpenFGA on Postgres in compose
  (REL3-23) ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- **modeling**: OpenFGA conditions in models, grants and the testkit (DX3-17)
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

- **panel**: Error boundaries, inline API errors, real pagination, mobile nav, a11y (DX3-13..16)
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))

### Testing

- Fix CI failures from registry pinning and global model registration
  ([#30](https://github.com/saladgg/py-authz/pull/30),
  [`5bdc2ba`](https://github.com/saladgg/py-authz/commit/5bdc2ba677daf39ed6c83236b902a9fa7ae44e61))


## v2.2.0 (2026-11-27)

### Features

- Schema migrations, audit store_id and batching, RBAC cache, Prometheus, 100% coverage (audit round
  3 batch 4) ([#29](https://github.com/saladgg/py-authz/pull/29),
  [`5bb473f`](https://github.com/saladgg/py-authz/commit/5bb473f7577bd548d073f006a1219ca5d4f93670))


## v2.1.0 (2026-11-25)

### Bug Fixes

- **control-plane**: Key SA lockout on account and client network (SEC3-13)
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

- **modeling**: Validator and generator reject models OpenFGA rejects (ARCH3-6)
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

### Documentation

- README accuracy, release metadata, Python 3.12 support (DX3-9, DX3-10, DX3-11, DX3-12)
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

- **todos**: Record round-3 batch 3 in the 10-13 checklists
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

### Features

- **clients**: Real explain() paths via OpenFGA /expand (ARCH3-8)
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

### Performance Improvements

- **metrics**: Deque observation buffer; request ids in control-plane logs (REL3-24)
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

### Refactoring

- Boundary cleanups (ARCH3-17) ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

### Testing

- 95% coverage floor and unit coverage of control-plane lifespan (DX3-4)
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

- Import every example; run seed + six examples in the live job (DX3-6)
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

- Injectable cache clock and event-driven lock/job tests (DX3-5)
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))

- Isolate control-plane settings tests from exported CONTROL_PLANE_* vars
  ([#28](https://github.com/saladgg/py-authz/pull/28),
  [`3e715c4`](https://github.com/saladgg/py-authz/commit/3e715c4f6126386e6c59a6627cfb4eef9dd124b5))


## v2.0.0 (2026-11-24)

### Bug Fixes

- Migrate CLI safety, bounded paging, cross-tenant sweep (DX3-8, REL3-15, DX3-2)
  ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

- Third-pass audit backlogs and first remediation batch (docs/todos/10-13)
  ([#17](https://github.com/saladgg/py-authz/pull/17),
  [`39b1d29`](https://github.com/saladgg/py-authz/commit/39b1d296dd8af336939e870d2be164769d530ba2))

- **auth**: Harden operator token acceptance; 401 not 500 from Keycloak middleware (SEC3-8, SEC3-14,
  DX3-3) ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

- **client**: Idempotency-aware retries, idempotent writes, 4xx classification (REL3-6, ARCH3-10,
  ARCH3-7, REL3-17) ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

- **control-panel**: BFF hardening, CI, tests and vulnerable deps (SEC3-10, SEC3-12, SEC3-15, DX3-7,
  DX3-16) ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

- **control-panel**: Generate Next route types before tsc in typecheck
  ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

- **control-plane**: Lifespan safety, pool sizing, audit flush, error exposure (REL3-12, REL3-14,
  REL3-8, SEC3-11) ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

- **control-plane**: Readiness probes, SA auth cost, job lifecycle (REL3-7, REL3-13, SEC3-9, REL3-3,
  REL3-9) ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

- **control-plane**: Tenant lifecycle and cache correctness (SEC3-6, SEC3-7, REL3-2, REL3-4, REL3-5,
  REL3-18) ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

- **deps**: Upgrade vulnerable locked packages; raise pyjwt floor to 2.15
  ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

- **modeling**: Authorization-semantics correctness (ARCH3-2, ARCH3-3, ARCH3-4, ARCH3-5)
  ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

### Build System

- **make**: Mirror CI locally; live-test and panel targets
  ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))

### Documentation

- File the third-pass audit as docs/todos/10-13 (security, architecture
  ([#17](https://github.com/saladgg/py-authz/pull/17),
  [`39b1d29`](https://github.com/saladgg/py-authz/commit/39b1d296dd8af336939e870d2be164769d530ba2))

- **todos**: Record second-batch remediation status (docs/todos/10-13)
  ([#18](https://github.com/saladgg/py-authz/pull/18),
  [`1f5c63f`](https://github.com/saladgg/py-authz/commit/1f5c63f12e2641e5d5dcf071a6ed35e93159b251))


## v1.6.0 (2026-09-07)

### Features

- Control-plane API + Next.js control panel (docs/todos/09, CP-1..CP-19)
  ([#16](https://github.com/saladgg/py-authz/pull/16),
  [`ee34bd3`](https://github.com/saladgg/py-authz/commit/ee34bd34a69ffbd67eb6ff114c8edd617b1b6e10))


## v1.5.0 (2026-09-05)

### Features

- Close out second-pass audit (Tiers 3-6 across backlogs 05-08)
  ([#10](https://github.com/saladgg/py-authz/pull/10),
  [`dba7cc7`](https://github.com/saladgg/py-authz/commit/dba7cc7c0aa9c2107277414f3f023775c1b99f66))


## v1.4.0 (2026-09-02)

### Features

- Second-pass audit and remediation (Tiers 0-2) ([#9](https://github.com/saladgg/py-authz/pull/9),
  [`d09dd9c`](https://github.com/saladgg/py-authz/commit/d09dd9c487d110e08ff8a94c9503e95687b54677))


## v1.3.0 (2026-09-01)

### Features

- Comprehensive audit remediation and dependency updates
  ([#8](https://github.com/saladgg/py-authz/pull/8),
  [`f5e2cea`](https://github.com/saladgg/py-authz/commit/f5e2ceacdf7f5f95ceab10029335c1fda9489de6))


## v1.2.0 (2026-04-26)

### Bug Fixes

- **FX-00013**: Update semantic-release configs to pick dist contents for assets
  ([#6](https://github.com/saladgg/py-authz/pull/6),
  [`11d6fa4`](https://github.com/saladgg/py-authz/commit/11d6fa4262e829c4b258edbc5ab26cf4a09d7936))

- **FX-00014**: Complete local dev stack for Keycloak adapter and runnable examples
  ([`3127c52`](https://github.com/saladgg/py-authz/commit/3127c5240900fe95a52c02db148c08d4ffd863ae))

### Documentation

- **AC-00017**: Expand architecture and getting-started guides add runnable examples
  ([#7](https://github.com/saladgg/py-authz/pull/7),
  [`d25bf54`](https://github.com/saladgg/py-authz/commit/d25bf540d087f3b63b520ab25d1e0c478304fcc3))

### Features

- **BE-0009**: Add list_objects, contextual tuples, and testkit fake
  ([`27d0254`](https://github.com/saladgg/py-authz/commit/27d0254da71fa00904fe27418e3ec0b5229a783e))


## v1.1.1 (2026-04-22)

### Bug Fixes

- **FX-00013**: Update semantic-release configs to pick dist contents for assets
  ([#6](https://github.com/saladgg/py-authz/pull/6),
  [`11d6fa4`](https://github.com/saladgg/py-authz/commit/11d6fa4262e829c4b258edbc5ab26cf4a09d7936))


## v1.1.0 (2026-04-21)

### Documentation

- **FX-00011**: Improve tehnical documentation. ([#4](https://github.com/saladgg/py-authz/pull/4),
  [`0c45cbc`](https://github.com/saladgg/py-authz/commit/0c45cbc215fd939bc1994b88386d2209e344ce22))

### Features

- **FX-00012**: Add explain API, bulk enforcement and relationship API
  ([#5](https://github.com/saladgg/py-authz/pull/5),
  [`e8561e8`](https://github.com/saladgg/py-authz/commit/e8561e81243e716dbc9d0634e82d50d91221687e))


## v1.0.0 (2026-04-20)

### Bug Fixes

- **Fx-0001**: Add empty CHANGELOG file and update release token
  ([#3](https://github.com/saladgg/py-authz/pull/3),
  [`7c3bcba`](https://github.com/saladgg/py-authz/commit/7c3bcba841be374ade2e0e3d55a1ca8d5d254d39))

- **TK-0008**: Repair release pipeline for python-semantic-release v
  ([#2](https://github.com/saladgg/py-authz/pull/2),
  [`3f83269`](https://github.com/saladgg/py-authz/commit/3f832692e9685a44b0fef41c13f52fd367e42828))

### Chores

- **TK-0008**: Expand unit-test coverage and split release pipeline
  ([#1](https://github.com/saladgg/py-authz/pull/1),
  [`55f0e2a`](https://github.com/saladgg/py-authz/commit/55f0e2abd9609e3cb03a5f13e1cbd3d5ad17cd1e))

### Documentation

- * add clear docstrings across all modules for maintainability
  ([`478e8b1`](https://github.com/saladgg/py-authz/commit/478e8b1eb8fd6d03a6235ae429f41432ee90a4fe))

### Features

- Initial implementation of drf-authz
  ([`9fc5b7f`](https://github.com/saladgg/py-authz/commit/9fc5b7f9c8b9979b6a0581ec09c4623f7c15558d))

- **AA-0003**: Rename and re-architect library from drf-authz to django-authz
  ([`a227306`](https://github.com/saladgg/py-authz/commit/a227306d433a914ab392a6a7fc9a28d578d3a874))

- **AA-0004**: Update configuration files
  ([`85f83bd`](https://github.com/saladgg/py-authz/commit/85f83bdbf17dacca65115adf000b54d650aeec84))

- **TK-0005**: Remove django dependency, rename and refactor the lib for more flexibility
  ([`478e8b1`](https://github.com/saladgg/py-authz/commit/478e8b1eb8fd6d03a6235ae429f41432ee90a4fe))

- **TK-0006**: Add multi-tenant support, provisioning, migrations, persistence, and distributed
  locking
  ([`f96ecd3`](https://github.com/saladgg/py-authz/commit/f96ecd3059c4e50cd35c9598cce56ecb2ced28fa))

- **TK-0007**: Add audit logging, model validation, request context, and packaging pipeline
  ([`f37ed51`](https://github.com/saladgg/py-authz/commit/f37ed513b2a9172b8dcd9a6b1f7fb8739531fd81))

- **TK-0009**: Force generate detailed changelog for initial commit.
  ([`c427736`](https://github.com/saladgg/py-authz/commit/c427736403d272444d581a93ba16ba8581df3b09))
