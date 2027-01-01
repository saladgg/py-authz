import { FileUp } from "lucide-react";
import type { Metadata } from "next";

import { DataTable } from "@/components/app/data-table";
import { LoadError } from "@/components/app/load-error";
import { OnboardingWizard } from "@/components/app/onboarding-wizard";
import { PageHeader, Section } from "@/components/app/page-header";
import { PrincipalName } from "@/components/app/principal-name";
import { JobStatusBadge } from "@/components/app/status-badge";
import { Timestamp } from "@/components/app/timestamp";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { loadOperatorEmails } from "@/lib/operators";
import type { ListResponse, OnboardingJob } from "@/lib/types";

export const metadata: Metadata = { title: "Onboarding" };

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
          <Section title="Recent onboardings">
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
                  className: "sm:whitespace-normal",
                  cell: (j) => String(j.params?.reason ?? "—"),
                },
                { header: "Started", cell: (j) => <Timestamp value={j.created_at} /> },
                { header: "Initiated by", cell: (j) => <PrincipalName id={j.initiated_by} emails={emails} /> },
              ]}
              rows={jobs.data.items}
              rowKey={(j) => j.id}
              emptyIcon={FileUp}
              emptyMessage="No tenant has been onboarded from a template yet."
            />
          </Section>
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
