import { DataTable } from "@/components/app/data-table";
import { PageHeader } from "@/components/app/page-header";
import { RolesPanel } from "@/components/app/roles-panel";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { LoadError } from "@/components/app/load-error";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { listAllTenantIds } from "@/lib/tenants";
import type { ListResponse, Operator } from "@/lib/types";

export default async function OperatorsPage() {
  const [operators, tenants] = await Promise.all([
    load(apiFetch<ListResponse<Operator>>("/api/v1/operators")),
    load(listAllTenantIds()),
  ]);

  if (!operators.ok) {
    return (
      <div>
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
          <CardTitle className="text-base">Role assignment</CardTitle>
        </CardHeader>
        <CardContent>
          {tenants.ok ? null : (
            <div className="mb-4">
              <LoadError title="Couldn't load tenants" result={tenants} />
            </div>
          )}
          <RolesPanel tenantIds={tenants.ok ? tenants.data : []} />
        </CardContent>
      </Card>

      <div>
        <h2 className="mb-2 text-sm font-semibold">Known operators</h2>
        <p className="mb-2 text-sm text-muted-foreground">
          Every subject that has ever logged in — grant one a role above using their subject (without the
          &quot;user:&quot; prefix).
        </p>
        <DataTable
          columns={[
            { header: "Subject", cell: (o: Operator) => o.subject },
            { header: "Email", cell: (o: Operator) => o.email ?? "—" },
            {
              header: "First seen",
              cell: (o: Operator) => new Date(o.created_at).toLocaleString(),
            },
          ]}
          rows={operators.data.items}
          rowKey={(o) => String(o.id)}
          emptyMessage="No operators have logged in yet."
        />
      </div>
    </div>
  );
}
