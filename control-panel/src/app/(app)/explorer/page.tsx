import { PageHeader } from "@/components/app/page-header";
import { RelationshipExplorer } from "@/components/app/relationship-explorer";
import { LoadError } from "@/components/app/load-error";
import { load } from "@/lib/load";
import { listAllTenantIds } from "@/lib/tenants";

export default async function ExplorerPage({
  searchParams,
}: {
  searchParams: Promise<{ tenant_id?: string }>;
}) {
  const { tenant_id: initialTenantId } = await searchParams;
  const tenants = await load(listAllTenantIds());

  return (
    <div>
      <PageHeader
        title="Relationship Explorer"
        description={'"Who has viewer on document:roadmap?" / "What can user:alice access?" — plus manual grant/revoke.'}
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
