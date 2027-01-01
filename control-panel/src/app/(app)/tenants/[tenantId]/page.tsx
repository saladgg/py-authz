import { Network, RefreshCw, ScrollText, Trash2 } from "lucide-react";
import type { Metadata } from "next";

import { ConfirmDialog } from "@/components/app/confirm-dialog";
import { PageHeader } from "@/components/app/page-header";
import { TenantModelPanel } from "@/components/app/tenant-model-panel";
import { Button, LinkButton } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { deprovisionTenant, provisionTenant } from "@/lib/actions";
import { LoadError } from "@/components/app/load-error";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { loadOperatorEmails } from "@/lib/operators";
import type { ListResponse, ModelVersion, Tenant } from "@/lib/types";

export async function generateMetadata({
  params,
}: {
  params: Promise<{ tenantId: string }>;
}): Promise<Metadata> {
  return { title: (await params).tenantId };
}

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
    <div className="space-y-6">
      <PageHeader
        parent={{ href: "/tenants", label: "Tenants" }}
        title={tenantId}
        description={
          tenant ? (
            <>
              Store ID: <code className="text-xs wrap-anywhere">{tenant.store_id}</code>
            </>
          ) : undefined
        }
        actions={
          !tenantResult.ok && [403, 404].includes(tenantResult.status) ? null : (
          <>
            <ConfirmDialog
              triggerElement={<Button variant="outline" />}
              triggerLabel={
                <>
                  <RefreshCw />
                  Re-provision
                </>
              }
              title={`Re-provision ${tenantId}?`}
              description="Creates this tenant's OpenFGA store if it is missing. A store that is already there is kept, with its data."
              confirmLabel="Re-provision"
              onConfirm={provisionTenant.bind(null, tenantId)}
              successMessage="Tenant provisioned."
            />
            <ConfirmDialog
              triggerElement={<Button variant="destructive-outline" />}
              triggerLabel={
                <>
                  <Trash2 />
                  Deprovision
                </>
              }
              title={`Deprovision ${tenantId}?`}
              description="This permanently deletes the real OpenFGA store and this tenant's records, along with the Keycloak groups and roles onboarding created for it. Accounts are kept. This cannot be undone."
              confirmLabel="Deprovision"
              destructive
              // A bound Server Action, not a closure: this is a Server
              // Component, and React refuses to pass it a plain function.
              onConfirm={deprovisionTenant.bind(null, tenantId)}
              successMessage="Tenant deprovisioned."
              redirectTo="/tenants"
            />
          </>
          )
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
          <div className="flex flex-wrap gap-2">
            <LinkButton variant="outline" href={`/explorer?tenant_id=${encodeURIComponent(tenantId)}`}>
              <Network />
              Relationships
            </LinkButton>
            <LinkButton variant="outline" href={`/audit?tenant_id=${encodeURIComponent(tenantId)}`}>
              <ScrollText />
              Audit log
            </LinkButton>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Authorization model</CardTitle>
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
