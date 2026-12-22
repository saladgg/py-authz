import { DataTable } from "@/components/app/data-table";
import { LoadError } from "@/components/app/load-error";
import { OnboardingWizard } from "@/components/app/onboarding-wizard";
import { PageHeader } from "@/components/app/page-header";
import { PrincipalName } from "@/components/app/principal-name";
import { JobStatusBadge } from "@/components/app/status-badge";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { loadOperatorEmails } from "@/lib/operators";
import type { ListResponse, OnboardingJob } from "@/lib/types";

export default async function OnboardingPage() {
  const [jobs, emails] = await Promise.all([
    load(
      apiFetch<ListResponse<OnboardingJob>>("/api/v1/onboarding/jobs", {
        searchParams: { limit: 20 },
      }),
    ),
    loadOperatorEmails(),
  ]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Onboarding"
        description="Set up a tenant's users, groups, roles and permissions from one file."
      />
      {jobs.ok ? (
        <>
          <OnboardingWizard />
          <div>
            <h2 className="mb-2 text-sm font-semibold">Recent onboardings</h2>
            <DataTable
              columns={[
                {
                  header: "Tenant",
                  cell: (j: OnboardingJob) => (
                    <span className="font-medium">{String(j.params?.tenant_id ?? "—")}</span>
                  ),
                },
                { header: "Status", cell: (j) => <JobStatusBadge status={j.status} /> },
                {
                  header: "Reason",
                  className: "whitespace-normal",
                  cell: (j) => String(j.params?.reason ?? "—"),
                },
                { header: "Started", cell: (j) => new Date(j.created_at).toLocaleString() },
                { header: "Initiated by", cell: (j) => <PrincipalName id={j.initiated_by} emails={emails} /> },
              ]}
              rows={jobs.data.items}
              rowKey={(j) => j.id}
              emptyMessage="No tenant has been onboarded from a template yet."
            />
          </div>
        </>
      ) : (
        <LoadError
          title="Couldn't load onboarding"
          result={jobs}
          forbidden="You need system#operator (or higher) to onboard tenants."
        />
      )}
    </div>
  );
}
