import { Download, ScrollText } from "lucide-react";
import type { Metadata } from "next";

import { AuditDetailDialog } from "@/components/app/audit-detail-dialog";
import { AuditFilterBar } from "@/components/app/audit-filter-bar";
import { AllowedBadge } from "@/components/app/status-badge";
import { DataTable } from "@/components/app/data-table";
import { PageHeader } from "@/components/app/page-header";
import { CursorPagination } from "@/components/app/pagination";
import { AnchorButton } from "@/components/ui/button";
import { Timestamp } from "@/components/app/timestamp";
import { PrincipalName } from "@/components/app/principal-name";
import { LoadError } from "@/components/app/load-error";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { loadPrincipalNames } from "@/lib/operators";
import type { AuditLogEntry, AuditLogPage } from "@/lib/types";

export const metadata: Metadata = { title: "Audit Log" };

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

  const [result, names] = await Promise.all([
    load(apiFetch<AuditLogPage>("/api/v1/audit-logs", {
      searchParams: {
        tenant_id: params.tenant_id,
        user_id: params.user_id,
        action: params.action,
        resource: params.resource,
        allowed: params.allowed,
        limit: PAGE_SIZE,
        cursor,
      },
    })),
    loadPrincipalNames(),
  ]);
  const entries: AuditLogEntry[] = result.ok ? result.data.items : [];

  const exportQuery = new URLSearchParams(
    Object.entries(params).filter(([key, value]) => key !== "cursor" && key !== "offset" && value) as [string, string][],
  ).toString();

  return (
    <div className="space-y-6">
      <PageHeader
        title="Audit Log"
        description="Every authorization decision, grant, and revoke this deployment has logged."
        actions={
          // Not <Link>s: prefetching would run the whole export.
          <>
            <AnchorButton
              href={`/api/export/audit-logs?format=csv&${exportQuery}`}
              download
              variant="outline"
            >
              <Download />
              Export CSV
            </AnchorButton>
            <AnchorButton
              href={`/api/export/audit-logs?format=json&${exportQuery}`}
              download
              variant="outline"
            >
              <Download />
              Export JSON
            </AnchorButton>
          </>
        }
      />

      {/* Keyed, so "Clear" and links here with other filters refill it. */}
      <AuditFilterBar key={exportQuery} />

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
                cell: (e: AuditLogEntry) => <Timestamp value={e.timestamp} />,
              },
              { header: "Tenant", cell: (e: AuditLogEntry) => e.tenant_id ?? "—" },
              { header: "User", cell: (e: AuditLogEntry) => <PrincipalName id={e.user_id} emails={names} /> },
              { header: "Action", cell: (e: AuditLogEntry) => <code className="text-xs">{e.action}</code> },
              { header: "Resource", cell: (e: AuditLogEntry) => <code className="text-xs">{e.resource}</code> },
              { header: "Decision", cell: (e: AuditLogEntry) => <AllowedBadge allowed={e.allowed} /> },
              {
                header: "Details",
                actions: true,
                cell: (e: AuditLogEntry) => <AuditDetailDialog entry={e} name={names.get(e.user_id)} />,
              },
            ]}
            rows={entries}
            rowKey={(e) => String(e.id)}
            emptyIcon={ScrollText}
            emptyMessage={
              exportQuery ? "No audit events match these filters." : "Nothing has been logged yet."
            }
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
