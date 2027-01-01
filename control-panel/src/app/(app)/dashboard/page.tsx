import { ArrowRight, Building2, CircleCheck, CircleX, ShieldCheck } from "lucide-react";
import type { Metadata } from "next";
import type { ReactNode } from "react";

import { DataTable } from "@/components/app/data-table";
import { LoadError } from "@/components/app/load-error";
import { PageHeader, Section } from "@/components/app/page-header";
import { PrincipalName } from "@/components/app/principal-name";
import { Timestamp } from "@/components/app/timestamp";
import { LinkButton } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { apiFetch } from "@/lib/api";
import { env } from "@/lib/env";
import { load } from "@/lib/load";
import { share } from "@/lib/metrics";
import { loadPrincipalNames } from "@/lib/operators";
import type { AuditLogEntry, AuditLogPage, HealthStatus, MetricsSnapshot, TenantList } from "@/lib/types";

export const metadata: Metadata = { title: "Dashboard" };

const DEPENDENCIES: Record<string, string> = { postgres: "Postgres", openfga: "OpenFGA", redis: "Redis" };

/** Backend `GET /health` is unauthenticated/unversioned (see
 * `routes/health.py`) — fetched directly rather than through
 * `apiFetch()`, which always attaches a bearer token. */
async function fetchHealth(): Promise<HealthStatus | null> {
  try {
    const base = env.controlPlaneApiUrl().replace(/\/$/, "");
    const res = await fetch(`${base}/health`, { cache: "no-store" });
    // 503 still carries a body naming the failed check (`ReadinessOut`).
    if (!res.ok && res.status !== 503) return null;
    return (await res.json()) as HealthStatus;
  } catch {
    return null;
  }
}

export default async function DashboardPage() {
  const [health, metrics, tenants, denials, names] = await Promise.all([
    fetchHealth(),
    load(apiFetch<MetricsSnapshot>("/api/v1/metrics")),
    // One row is enough: the count comes from the server's `total` (DX3-14).
    load(apiFetch<TenantList>("/api/v1/tenants", { searchParams: { limit: 1 } })),
    load(apiFetch<AuditLogPage>("/api/v1/audit-logs", { searchParams: { allowed: "false", limit: 5 } })),
    loadPrincipalNames(),
  ]);

  const counters = metrics.ok ? metrics.data.counters : {};
  const allowed = counters["authz_allowed_total"] ?? 0;
  const denied = counters["authz_denied_total"] ?? 0;
  const cached = counters["authz_cache_hit_total"] ?? 0;
  const decided = allowed + denied;

  return (
    <div className="space-y-6">
      <PageHeader title="Dashboard" description="System health and recent authorization activity." />

      {!metrics.ok && metrics.status !== 403 ? (
        <LoadError title="Couldn't load activity metrics" result={metrics} />
      ) : null}

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-[1fr_1.4fr_1fr]">
        <Card>
          <CardHeader>
            <CardTitle>System health</CardTitle>
          </CardHeader>
          <CardContent>
            {health ? (
              <ul className="space-y-2.5">
                {Object.entries(health.checks).map(([name, status]) => (
                  <li key={name} className="flex items-center justify-between gap-2">
                    {DEPENDENCIES[name] ?? name}
                    <Health ok={status === "ok"} />
                  </li>
                ))}
              </ul>
            ) : (
              <p className="flex gap-2 text-destructive">
                <CircleX className="mt-0.5 size-4 shrink-0" />
                Couldn&apos;t reach the control-plane API&apos;s health endpoint.
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Decisions since the API started</CardTitle>
          </CardHeader>
          <CardContent>
            {!metrics.ok ? (
              <p className="text-muted-foreground">You need system#auditor (or higher) to see these.</p>
            ) : decided === 0 ? (
              <p className="text-muted-foreground">No permission checks yet.</p>
            ) : (
              <>
                <dl className="space-y-2.5">
                  <Figure label="Allowed" value={allowed} note={share(allowed, decided)} />
                  <Figure label="Denied" value={denied} note={share(denied, decided)} />
                  <Figure label="Answered from cache" value={cached} note={share(cached, decided)} />
                </dl>
                <div aria-hidden className="mt-4 flex h-1.5 gap-0.5 overflow-hidden rounded-full">
                  <span className="bg-success" style={{ flexGrow: allowed }} />
                  <span className="bg-destructive" style={{ flexGrow: denied }} />
                </div>
              </>
            )}
          </CardContent>
        </Card>

        <Card className="md:max-lg:col-span-2">
          <CardHeader>
            <CardTitle>Tenants</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col justify-between gap-4">
            {tenants.ok ? (
              <p>
                {tenants.data.total != null
                  ? `${tenants.data.total.toLocaleString("en")} tenant${tenants.data.total === 1 ? "" : "s"}, each with its own OpenFGA store.`
                  : "Each tenant has its own OpenFGA store."}
              </p>
            ) : (
              <p className="text-muted-foreground">
                {tenants.status === 403
                  ? "You need system#auditor (or higher) to list tenants."
                  : "Couldn't load tenants."}
              </p>
            )}
            {tenants.ok ? (
              <LinkButton href="/tenants" variant="outline" size="sm" className="self-start">
                <Building2 />
                View tenants
              </LinkButton>
            ) : null}
          </CardContent>
        </Card>
      </div>

      {denials.ok ? (
        <Section
          title="Recently denied"
          actions={
            <LinkButton href="/audit?allowed=false" variant="ghost" size="sm">
              All denied
              <ArrowRight />
            </LinkButton>
          }
        >
          <DataTable
            columns={[
              { header: "When", cell: (e: AuditLogEntry) => <Timestamp value={e.timestamp} /> },
              { header: "Who", cell: (e) => <PrincipalName id={e.user_id} emails={names} /> },
              { header: "Wanted", cell: (e) => <code className="text-xs">{e.action}</code> },
              { header: "On", cell: (e) => <code className="text-xs">{e.resource}</code> },
            ]}
            rows={denials.data.items}
            rowKey={(e) => String(e.id)}
            emptyIcon={ShieldCheck}
            emptyMessage="Nobody has been denied access."
          />
        </Section>
      ) : denials.status !== 403 ? (
        <LoadError title="Couldn't load recent denials" result={denials} />
      ) : null}
    </div>
  );
}

function Health({ ok }: { ok: boolean }): ReactNode {
  const Icon = ok ? CircleCheck : CircleX;
  return (
    <span className={`flex items-center gap-1.5 ${ok ? "text-success" : "font-medium text-destructive"}`}>
      <Icon className="size-4" />
      {ok ? "Working" : "Unavailable"}
    </span>
  );
}

function Figure({ label, value, note }: { label: string; value: number; note: string | null }) {
  return (
    <div className="flex items-baseline justify-between gap-2 tabular-nums">
      <dt>{label}</dt>
      <dd className="font-medium">
        {value.toLocaleString("en")}
        <span className="ml-2 inline-block w-10 text-right font-normal text-muted-foreground">{note}</span>
      </dd>
    </div>
  );
}
