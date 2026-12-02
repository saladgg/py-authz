import { DataTable } from "@/components/app/data-table";
import { JobStatusBadge } from "@/components/app/status-badge";
import { MigrationRunner } from "@/components/app/migration-runner";
import { LoadError } from "@/components/app/load-error";
import { PageHeader } from "@/components/app/page-header";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { listAllTenantIds } from "@/lib/tenants";
import type { ListResponse, MigrationJob } from "@/lib/types";

export default async function MigrationsPage() {
  const [tenants, jobs] = await Promise.all([
    load(listAllTenantIds()),
    load(apiFetch<ListResponse<MigrationJob>>("/api/v1/migrations", { searchParams: { limit: 20 } })),
  ]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Migrations"
        description="Roll the currently registered model out across one or every tenant."
      />

      {tenants.ok ? (
        <MigrationRunner tenantIds={tenants.data} />
      ) : (
        <LoadError title="Couldn't load tenants" result={tenants} />
      )}

      <div>
        <h2 className="mb-2 text-sm font-semibold">Recent jobs</h2>
        {jobs.ok ? (
        <DataTable
          columns={[
            { header: "Job", cell: (j: MigrationJob) => <code className="text-xs">{j.id}</code> },
            { header: "Status", cell: (j: MigrationJob) => <JobStatusBadge status={j.status} /> },
            {
              header: "Started",
              cell: (j: MigrationJob) => (j.started_at ? new Date(j.started_at).toLocaleString() : "—"),
            },
            {
              header: "Finished",
              cell: (j: MigrationJob) => (j.finished_at ? new Date(j.finished_at).toLocaleString() : "—"),
            },
            { header: "Initiated by", cell: (j: MigrationJob) => j.initiated_by ?? "—" },
          ]}
          rows={jobs.data.items}
          rowKey={(j) => j.id}
          emptyMessage="No migration jobs yet."
        />
        ) : (
          <LoadError
            title="Couldn't load recent jobs"
            result={jobs}
            forbidden="You need system#auditor (or higher) to view migration jobs."
          />
        )}
      </div>
    </div>
  );
}
