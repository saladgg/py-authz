import Link from "next/link";

import { CreateTenantDialog } from "@/components/app/create-tenant-dialog";
import { DataTable } from "@/components/app/data-table";
import { LoadError } from "@/components/app/load-error";
import { PageHeader } from "@/components/app/page-header";
import { Pagination } from "@/components/app/pagination";
import { Button } from "@/components/ui/button";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import type { TenantList } from "@/lib/types";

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
    <div>
      <PageHeader
        title="Tenants"
        description={
          result.ok && result.data.total != null
            ? `${result.data.total} tenant${result.data.total === 1 ? "" : "s"} in this deployment.`
            : "Every tenant this deployment knows about."
        }
        actions={
          <>
            <Button variant="outline" render={<Link href="/onboarding" />}>
              Onboard from template
            </Button>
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
                cell: (tenantId: string) => <span className="font-medium">{tenantId}</span>,
              },
              {
                header: "",
                className: "text-right",
                cell: (tenantId: string) => (
                  <Button
                    variant="outline"
                    size="sm"
                    render={<Link href={`/tenants/${encodeURIComponent(tenantId)}`} />}
                  >
                    View
                  </Button>
                ),
              },
            ]}
            rows={result.data.items}
            rowKey={(tenantId) => tenantId}
            emptyMessage="No tenants yet — provision one to get started."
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
