import { Download } from "lucide-react";
import Link from "next/link";

import { AuditDetailDialog } from "@/components/app/audit-detail-dialog";
import { AuditFilterBar } from "@/components/app/audit-filter-bar";
import { AllowedBadge } from "@/components/app/status-badge";
import { DataTable } from "@/components/app/data-table";
import { PageHeader } from "@/components/app/page-header";
import { CursorPagination } from "@/components/app/pagination";
import { Button } from "@/components/ui/button";
import { LoadError } from "@/components/app/load-error";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import type { AuditLogEntry, AuditLogPage } from "@/lib/types";

const PAGE_SIZE = 50;

type SearchParams = Record<string, string | undefined>;

export default async function AuditLogPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const params = await searchParams;
  // REL3-15 keyset paging: `cursor` is the previous page's `next_cursor`.
  const cursor = params.cursor || undefined;

  const result = await load(
    apiFetch<AuditLogPage>("/api/v1/audit-logs", {
      searchParams: {
        tenant_id: params.tenant_id,
        user_id: params.user_id,
        action: params.action,
        resource: params.resource,
        allowed: params.allowed,
        limit: PAGE_SIZE,
        cursor,
      },
    }),
  );
  const entries: AuditLogEntry[] = result.ok ? result.data.items : [];

  const exportQuery = new URLSearchParams(
    Object.entries(params).filter(([key, value]) => key !== "cursor" && key !== "offset" && value) as [string, string][],
  ).toString();

  return (
    <div>
      <PageHeader
        title="Audit Log"
        description="Every authorization decision, grant, and revoke this deployment has logged."
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              render={<Link href={`/api/export/audit-logs?format=csv&${exportQuery}`} />}
            >
              <Download className="size-4" />
              CSV
            </Button>
            <Button
              variant="outline"
              size="sm"
              render={<Link href={`/api/export/audit-logs?format=json&${exportQuery}`} />}
            >
              <Download className="size-4" />
              JSON
            </Button>
          </>
        }
      />

      <div className="mb-4">
        <AuditFilterBar />
      </div>

      {!result.ok ? (
        <LoadError
          title="Couldn't load the audit log"
          result={result}
          forbidden="Filtering across every tenant requires system#auditor — try adding a tenant_id, or ask for that role."
        />
      ) : (
        <>
          <DataTable
            columns={[
              {
                header: "Timestamp",
                cell: (e: AuditLogEntry) => new Date(e.timestamp).toLocaleString(),
              },
              { header: "Tenant", cell: (e: AuditLogEntry) => e.tenant_id ?? "—" },
              { header: "User", cell: (e: AuditLogEntry) => e.user_id },
              { header: "Action", cell: (e: AuditLogEntry) => <code className="text-xs">{e.action}</code> },
              { header: "Resource", cell: (e: AuditLogEntry) => <code className="text-xs">{e.resource}</code> },
              { header: "Decision", cell: (e: AuditLogEntry) => <AllowedBadge allowed={e.allowed} /> },
              {
                header: "",
                className: "text-right",
                cell: (e: AuditLogEntry) => <AuditDetailDialog entry={e} />,
              },
            ]}
            rows={entries}
            rowKey={(e) => String(e.id)}
            emptyMessage="No audit events match these filters."
          />

          <CursorPagination
            basePath="/audit"
            params={params}
            atStart={!cursor}
            nextCursor={result.ok ? result.data.next_cursor : null}
          />
        </>
      )}
    </div>
  );
}
