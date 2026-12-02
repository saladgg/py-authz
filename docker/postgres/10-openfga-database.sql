-- OpenFGA's own database on the dev Postgres (REL3-23). Runs once, when
-- the `postgres-data` volume is first initialised; `openfga-migrate`
-- then creates OpenFGA's tables in it. Kept separate from `py_authz` so
-- the live tests' table truncation never touches OpenFGA's data.
CREATE DATABASE openfga;
