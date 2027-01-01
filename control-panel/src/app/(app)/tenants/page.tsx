import { Building2, FileUp, Network, ScrollText } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";

import { CreateTenantDialog } from "@/components/app/create-tenant-dialog";
import { DataTable } from "@/components/app/data-table";
import { LoadError } from "@/components/app/load-error";
import { PageHeader } from "@/components/app/page-header";
import { Pagination } from "@/components/app/pagination";
import { LinkButton } from "@/components/ui/button";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import type { TenantList } from "@/lib/types";

export const metadata: Metadata = { title: "Tenants" };

const PAGE_SIZE = 50;

export default async function TenantsPage({
  searchParams,
}: {
  searchParams: Promise<{ offset?: string }>;
}) {
  const offset = Math.max(0, Number((await searchParams).offset ?? "0") || 0);
  const result = await load(
    apiFetch<TenantList>("/api/v1/tenants", { searchParams: { limit: PAGE_SIZE, offset } }),
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Tenants"
        description={
          result.ok && result.data.total != null
            ? `${result.data.total} tenant${result.data.total === 1 ? "" : "s"} in this deployment.`
            : "Every tenant this deployment knows about."
        }
        actions={
          <>
            <LinkButton variant="outline" href="/onboarding">
              <FileUp />
              Onboard from template
            </LinkButton>
            <CreateTenantDialog />
          </>
        }
      />

      {result.ok ? (
        <>
          <DataTable
            columns={[
              {
                header: "Tenant ID",
                cell: (tenantId: string) => (
                  <Link
                    href={`/tenants/${encodeURIComponent(tenantId)}`}
                    className="rounded-sm font-medium text-primary underline-offset-4 outline-none hover:underline focus-visible:ring-3 focus-visible:ring-ring/50"
                  >
                    {tenantId}
                  </Link>
                ),
              },
              {
                header: "Actions",
                actions: true,
                cell: (tenantId: string) => (
                  <div className="flex flex-wrap justify-end gap-1">
                    <LinkButton
                      variant="ghost"
                      size="sm"
                      href={`/explorer?tenant_id=${encodeURIComponent(tenantId)}`}
                      aria-label={`Relationships in ${tenantId}`}
                    >
                      <Network />
                      Relationships
                    </LinkButton>
                    <LinkButton
                      variant="ghost"
                      size="sm"
                      href={`/audit?tenant_id=${encodeURIComponent(tenantId)}`}
                      aria-label={`Audit log of ${tenantId}`}
                    >
                      <ScrollText />
                      Audit log
                    </LinkButton>
                  </div>
                ),
              },
            ]}
            rows={result.data.items}
            rowKey={(tenantId) => tenantId}
            emptyIcon={Building2}
            emptyMessage="No tenants yet. Onboard one from a template, or create an empty one."
          />
          <Pagination
            basePath="/tenants"
            offset={offset}
            pageSize={PAGE_SIZE}
            shown={result.data.items.length}
            total={result.data.total ?? null}
          />
        </>
      ) : (
        <LoadError
          title="Couldn't load tenants"
          result={result}
          forbidden="You need system#auditor (or higher) to list tenants."
        />
      )}
    </div>
  );
}
