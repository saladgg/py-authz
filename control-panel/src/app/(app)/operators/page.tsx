import { Users } from "lucide-react";
import type { Metadata } from "next";

import { DataTable } from "@/components/app/data-table";
import { PageHeader, Section } from "@/components/app/page-header";
import { Pagination } from "@/components/app/pagination";
import { RolesPanel } from "@/components/app/roles-panel";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { LoadError } from "@/components/app/load-error";
import { Timestamp } from "@/components/app/timestamp";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { loadPrincipalNames } from "@/lib/operators";
import { listAllTenantIds } from "@/lib/tenants";
import type { ListResponse, Operator } from "@/lib/types";

export const metadata: Metadata = { title: "Operators & Roles" };

const PAGE_SIZE = 50;

export default async function OperatorsPage({
  searchParams,
}: {
  searchParams: Promise<{ offset?: string }>;
}) {
  const offset = Math.max(0, Number((await searchParams).offset ?? "0") || 0);
  const [operators, tenants, names] = await Promise.all([
    load(
      apiFetch<ListResponse<Operator>>("/api/v1/operators", {
        searchParams: { limit: PAGE_SIZE, offset },
      }),
    ),
    load(listAllTenantIds()),
    loadPrincipalNames(),
  ]);

  if (!operators.ok) {
    return (
      <div className="space-y-6">
        <PageHeader title="Operators & Roles" />
        <LoadError
          title="Couldn't load this screen"
          result={operators}
          forbidden="You need system#auditor (or higher) to view operators."
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Operators & Roles"
        description="Who can use the control panel, and for what — assign a role scoped to the whole system or one tenant."
      />

      <Card>
        <CardHeader>
          <CardTitle>Role assignment</CardTitle>
        </CardHeader>
        <CardContent>
          {tenants.ok ? null : (
            <div className="mb-4">
              <LoadError title="Couldn't load tenants" result={tenants} />
            </div>
          )}
          <RolesPanel tenantIds={tenants.ok ? tenants.data : []} names={names} />
        </CardContent>
      </Card>

      <Section
        title="Known operators"
        description="Everyone who has ever signed in. To give one a role, use their subject above."
      >
        <DataTable
          columns={[
            { header: "Email", cell: (o: Operator) => o.email ?? "—" },
            { header: "Subject", cell: (o: Operator) => <code className="text-xs">{o.subject}</code> },
            {
              header: "First seen",
              cell: (o: Operator) => <Timestamp value={o.created_at} />,
            },
          ]}
          rows={operators.data.items}
          rowKey={(o) => String(o.id)}
          emptyIcon={Users}
          emptyMessage="No operators have logged in yet."
        />
        <Pagination
          basePath="/operators"
          offset={offset}
          pageSize={PAGE_SIZE}
          shown={operators.data.items.length}
          total={null}
        />
      </Section>
    </div>
  );
}
