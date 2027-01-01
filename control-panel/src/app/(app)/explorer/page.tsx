import type { Metadata } from "next";

import { PageHeader } from "@/components/app/page-header";
import { RelationshipExplorer } from "@/components/app/relationship-explorer";
import { LoadError } from "@/components/app/load-error";
import { load } from "@/lib/load";
import { listAllTenantIds } from "@/lib/tenants";

export const metadata: Metadata = { title: "Relationship Explorer" };

export default async function ExplorerPage({
  searchParams,
}: {
  searchParams: Promise<{ tenant_id?: string }>;
}) {
  const { tenant_id: initialTenantId } = await searchParams;
  const tenants = await load(listAllTenantIds());

  return (
    <div className="space-y-6">
      <PageHeader
        title="Relationship Explorer"
        description="See who holds which relation on what in one tenant, and grant or revoke it by hand."
      />
      {tenants.ok ? (
        <RelationshipExplorer tenantIds={tenants.data} initialTenantId={initialTenantId} />
      ) : (
        <LoadError
          title="Couldn't load tenants"
          result={tenants}
          forbidden="You need system#auditor (or higher) to list tenants."
        />
      )}
    </div>
  );
}
