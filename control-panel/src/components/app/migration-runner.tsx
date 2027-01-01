"use client";

import { Eye, Rocket } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/app/confirm-dialog";
import { JobStatusPoller } from "@/components/app/job-status-poller";
import { ToneBadge } from "@/components/app/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { startMigration } from "@/lib/actions";
import type { DryRunResult, MigrationJob } from "@/lib/types";

export function MigrationRunner({ tenantIds }: { tenantIds: string[] }) {
  const [allTenants, setAllTenants] = useState(true);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [pending, setPending] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<DryRunResult | null>(null);
  const [job, setJob] = useState<MigrationJob | null>(null);

  const targetTenantIds = allTenants ? undefined : Array.from(selected);

  const count = allTenants ? tenantIds.length : selected.size;
  const target = `${count} tenant${count === 1 ? "" : "s"}`;

  async function handlePreview() {
    setPending(true);
    setDryRunResult(null);
    try {
      const result = await startMigration({ dryRun: true, allTenants, tenantIds: targetTenantIds });
      if (result.success) setDryRunResult(result.data as DryRunResult);
      else toast.error(result.error);
    } finally {
      setPending(false);
    }
  }

  async function handleApply() {
    const result = await startMigration({ dryRun: false, allTenants, tenantIds: targetTenantIds });
    if (result.success) {
      setDryRunResult(null);
      setJob(result.data as MigrationJob);
    }
    return result;
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Roll out the current model</CardTitle>
          <CardDescription>Tenants that already have it are left alone.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <label className="flex min-h-6 w-fit items-center gap-2 text-sm">
            <Checkbox checked={allTenants} onCheckedChange={(v) => setAllTenants(Boolean(v))} />
            All tenants ({tenantIds.length})
          </label>

          {!allTenants ? (
            <div className="grid max-h-60 gap-x-4 gap-y-1 overflow-y-auto rounded-lg border p-3 sm:grid-cols-2 lg:grid-cols-3">
              {tenantIds.map((tenantId) => (
                <label key={tenantId} className="flex min-h-8 items-center gap-2 text-sm wrap-anywhere">
                  <Checkbox
                    checked={selected.has(tenantId)}
                    onCheckedChange={(checked) => {
                      setSelected((prev) => {
                        const next = new Set(prev);
                        if (checked) next.add(tenantId);
                        else next.delete(tenantId);
                        return next;
                      });
                    }}
                  />
                  {tenantId}
                </label>
              ))}
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" onClick={handlePreview} pending={pending} disabled={count === 0}>
              {pending ? null : <Eye />}
              Preview (dry run)
            </Button>
            <ConfirmDialog
              triggerElement={<Button disabled={pending || count === 0} />}
              triggerLabel={
                <>
                  <Rocket />
                  Apply
                </>
              }
              title={`Migrate ${target}?`}
              description="Each one gets the registered model. Checks use it as soon as it lands, so preview first if you aren't sure which tenants change."
              confirmLabel={`Migrate ${target}`}
              onConfirm={handleApply}
              successMessage="Migration started."
            />
            {count === 0 ? (
              <p className="text-sm text-muted-foreground">
                {tenantIds.length === 0 ? "There are no tenants to migrate." : "Choose at least one tenant."}
              </p>
            ) : null}
          </div>

          {dryRunResult ? (
            <div className="rounded-lg border p-3 text-sm">
              <p className="mb-2 font-medium">Dry run: nothing was changed</p>
              <ul className="space-y-1.5">
                {Object.entries(dryRunResult.would_change).map(([tenantId, wouldChange]) => (
                  <li key={tenantId} className="flex items-center justify-between">
                    <span>{tenantId}</span>
                    <ToneBadge
                      label={wouldChange ? "Would change" : "Up to date"}
                      tone={wouldChange ? "warning" : "neutral"}
                    />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {job ? <JobStatusPoller key={job.id} initialJob={job} /> : null}
    </div>
  );
}
