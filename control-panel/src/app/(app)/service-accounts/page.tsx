import { KeyRound } from "lucide-react";
import type { Metadata } from "next";

import { Badge } from "@/components/ui/badge";
import { CreateServiceAccountDialog } from "@/components/app/create-service-account-dialog";
import { DataTable } from "@/components/app/data-table";
import { PageHeader } from "@/components/app/page-header";
import { PrincipalName } from "@/components/app/principal-name";
import { ServiceAccountRowActions } from "@/components/app/service-account-row-actions";
import { RevokedBadge } from "@/components/app/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Timestamp } from "@/components/app/timestamp";
import { ApiError, apiFetch } from "@/lib/api";
import { loadOperatorEmails } from "@/lib/operators";
import type { ListResponse, ServiceAccount } from "@/lib/types";

export const metadata: Metadata = { title: "Service Accounts" };

export default async function ServiceAccountsPage() {
  let accounts: ServiceAccount[] = [];
  let accessError: string | null = null;
  const loadingEmails = loadOperatorEmails();

  try {
    const result = await apiFetch<ListResponse<ServiceAccount>>("/api/v1/service-accounts");
    accounts = result.items;
  } catch (error) {
    accessError =
      error instanceof ApiError && error.status === 403
        ? "You need system#auditor (or higher) to view service accounts."
        : "Failed to load service accounts.";
  }

  const emails = await loadingEmails;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Service Accounts"
        description="Machine identities for automation — CI pipelines, backing services."
        actions={<CreateServiceAccountDialog />}
      />

      {accessError ? (
        <Alert variant="destructive">
          <AlertTitle>Couldn&apos;t load service accounts</AlertTitle>
          <AlertDescription>{accessError}</AlertDescription>
        </Alert>
      ) : (
        <DataTable
          columns={[
            { header: "Name", cell: (a: ServiceAccount) => (
              <div className="sm:max-w-64 sm:whitespace-normal">
                <div className="font-medium">{a.name}</div>
                {a.description ? <div className="text-xs text-muted-foreground">{a.description}</div> : null}
              </div>
            ) },
            {
              header: "Scopes",
              cell: (a: ServiceAccount) => (
                <div className="flex flex-wrap gap-1 max-sm:justify-end">
                  {a.scopes.length ? (
                    a.scopes.map((scope) => (
                      <Badge key={scope} variant="secondary" className="font-mono">
                        {scope}
                      </Badge>
                    ))
                  ) : (
                    <span className="text-muted-foreground">none</span>
                  )}
                </div>
              ),
            },
            { header: "Status", cell: (a: ServiceAccount) => <RevokedBadge revokedAt={a.revoked_at} /> },
            {
              header: "Last used",
              cell: (a: ServiceAccount) => <Timestamp value={a.last_used_at} empty="Never" />,
            },
            { header: "Created by", cell: (a: ServiceAccount) => <PrincipalName id={a.created_by} emails={emails} /> },
            {
              header: "Actions",
              actions: true,
              cell: (a: ServiceAccount) => (
                <ServiceAccountRowActions id={a.id} name={a.name} revoked={a.revoked_at !== null} />
              ),
            },
          ]}
          rows={accounts}
          rowKey={(a) => a.id}
          emptyIcon={KeyRound}
          emptyMessage="No service accounts yet. Create one for a pipeline or a service that calls the API."
        />
      )}
    </div>
  );
}
