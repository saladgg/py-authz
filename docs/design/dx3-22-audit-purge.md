# DX3-22: `py-authz audit purge`

**Status:** shipped (batch 5, 2026-12-02).

## Problem

`audit_logs` grows without bound. The only retention help is a commented
SQL file (`storage/sql/audit_logs_retention.example.sql`). Every adopter
writes the same cron job, and a naive `DELETE ... WHERE timestamp < X`
on a large table holds locks and bloats WAL in one long transaction.

## Design

- **Library:** `PostgresAuditQuery.purge(before, *, tenant_id=None,
  batch_size=10_000, max_batches=None, pause=0.0) -> int`, plus
  `count_before(before, *, tenant_id=None)` for dry runs.
  - Each batch is its own statement, and so its own transaction:

    ```sql
    DELETE FROM audit_logs WHERE id IN (
      SELECT id FROM audit_logs
      WHERE "timestamp" < $1 [AND tenant_id = $2]
      ORDER BY "timestamp" LIMIT $n)
    ```

    `idx_audit_logs_timestamp` (0008) covers the inner scan. Locks are
    short, and an interrupted purge keeps what it already deleted.
  - The loop stops on a short batch, or after `max_batches` so a run fits
    a maintenance window. `pause` sleeps between batches to let
    replication keep up.
- **CLI:** `py-authz audit purge (--older-than 90d | --before
  2026-01-01) [--tenant T] [--batch-size N] [--max-batches N]
  [--dry-run] [--yes] [--dsn] [--json]`.
  - Durations accept `m`, `h`, `d` and `w`.
  - Like `migrate --all-tenants`, a real purge needs `--yes` when stdin
    isn't a TTY, and asks for confirmation (showing the row count) when
    it is.
  - Postgres errors exit 4, the same as `db`.
- **Partitioning:** stays a documented recipe
  (`audit_logs_retention.example.sql`, linked from the docs). Converting
  a live table can't be automated safely, and with partitions, dropping
  old ones replaces this command.

## Not doing

- No purge route in the control plane. Retention is an operator job on a
  schedule, not a button, and an HTTP route deleting audit history would
  itself need auditing.
- No archive-to-object-storage step. `--dry-run` plus your own `COPY`
  covers it, and formats vary too much to pick one.
