import { Rocket } from "lucide-react";
import type { Metadata } from "next";

import { DataTable } from "@/components/app/data-table";
import { JobStatusBadge } from "@/components/app/status-badge";
import { MigrationRunner } from "@/components/app/migration-runner";
import { LoadError } from "@/components/app/load-error";
import { PageHeader, Section } from "@/components/app/page-header";
import { PrincipalName } from "@/components/app/principal-name";
import { Timestamp } from "@/components/app/timestamp";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { loadOperatorEmails } from "@/lib/operators";
import { listAllTenantIds } from "@/lib/tenants";
import type { ListResponse, MigrationJob } from "@/lib/types";

export const metadata: Metadata = { title: "Migrations" };

export default async function MigrationsPage() {
  const [tenants, jobs, emails] = await Promise.all([
    load(listAllTenantIds()),
    load(apiFetch<ListResponse<MigrationJob>>("/api/v1/migrations", { searchParams: { limit: 20 } })),
    loadOperatorEmails(),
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

      <Section title="Recent jobs">
        {jobs.ok ? (
        <DataTable
          columns={[
            { header: "Job", cell: (j: MigrationJob) => <code className="text-xs" title={j.id}>{j.id.slice(0, 12)}…</code> },
            { header: "Status", cell: (j: MigrationJob) => <JobStatusBadge status={j.status} /> },
            {
              header: "Started",
              cell: (j: MigrationJob) => <Timestamp value={j.started_at} />,
            },
            {
              header: "Finished",
              cell: (j: MigrationJob) => <Timestamp value={j.finished_at} />,
            },
            { header: "Initiated by", cell: (j: MigrationJob) => <PrincipalName id={j.initiated_by} emails={emails} /> },
          ]}
          rows={jobs.data.items}
          rowKey={(j) => j.id}
          emptyIcon={Rocket}
          emptyMessage="No migration has run yet. Preview one above to see which tenants are behind."
        />
        ) : (
          <LoadError
            title="Couldn't load recent jobs"
            result={jobs}
            forbidden="You need system#auditor (or higher) to view migration jobs."
          />
        )}
      </Section>
    </div>
  );
}
