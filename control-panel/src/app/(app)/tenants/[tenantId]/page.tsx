import Link from "next/link";

import { ConfirmDialog } from "@/components/app/confirm-dialog";
import { PageHeader } from "@/components/app/page-header";
import { TenantModelPanel } from "@/components/app/tenant-model-panel";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { deprovisionTenant, provisionTenant } from "@/lib/actions";
import { LoadError } from "@/components/app/load-error";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { loadOperatorEmails } from "@/lib/operators";
import type { ListResponse, ModelVersion, Tenant } from "@/lib/types";

export default async function TenantDetailPage({
  params,
}: {
  params: Promise<{ tenantId: string }>;
}) {
  const { tenantId } = await params;

  const base = `/api/v1/tenants/${encodeURIComponent(tenantId)}`;
  const [tenantResult, historyResult, emails] = await Promise.all([
    load(apiFetch<Tenant>(base)),
    load(apiFetch<ListResponse<ModelVersion>>(`${base}/models/history`)),
    loadOperatorEmails(),
  ]);
  const tenant = tenantResult.ok ? tenantResult.data : null;

  return (
    <div>
      <PageHeader
        title={tenantId}
        description={tenant ? `Store ID: ${tenant.store_id}` : undefined}
        actions={
          <>
            <form action={async () => { "use server"; await provisionTenant(tenantId); }}>
              <Button type="submit" variant="outline" size="sm">
                Re-provision
              </Button>
            </form>
            <ConfirmDialog
              triggerElement={<Button variant="destructive" size="sm" />}
              triggerLabel="Deprovision"
              title={`Deprovision ${tenantId}?`}
              description="This permanently deletes the real OpenFGA store and this tenant's records, along with the Keycloak groups and roles onboarding created for it. Accounts are kept. This cannot be undone."
              confirmLabel="Deprovision"
              destructive
              // A bound Server Action, not a closure: this is a Server
              // Component, and React refuses to pass it a plain function.
              onConfirm={deprovisionTenant.bind(null, tenantId)}
              successMessage="Tenant deprovisioned."
            />
          </>
        }
      />

      {!tenantResult.ok ? (
        <LoadError
          title="Couldn't load tenant"
          result={tenantResult}
          forbidden="You need tenant#auditor on this tenant (or system#owner) to view it."
          notFound="This tenant doesn't exist."
        />
      ) : (
        <div className="space-y-6">
          <div className="flex gap-2 text-sm">
            <Button
              variant="link"
              className="h-auto p-0"
              render={<Link href={`/explorer?tenant_id=${encodeURIComponent(tenantId)}`} />}
            >
              Relationship explorer for this tenant →
            </Button>
            <span className="text-muted-foreground">·</span>
            <Button
              variant="link"
              className="h-auto p-0"
              render={<Link href={`/audit?tenant_id=${encodeURIComponent(tenantId)}`} />}
            >
              Audit log for this tenant →
            </Button>
          </div>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">Authorization model</CardTitle>
            </CardHeader>
            <CardContent>
              {historyResult.ok ? null : (
                <div className="mb-4">
                  <LoadError title="Couldn't load model history" result={historyResult} />
                </div>
              )}
              <TenantModelPanel
                tenantId={tenantId}
                history={historyResult.ok ? historyResult.data.items : []}
                emails={emails}
              />
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
