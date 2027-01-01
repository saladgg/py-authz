import { Gauge } from "lucide-react";
import type { Metadata } from "next";

import { CacheInvalidateForm } from "@/components/app/cache-invalidate-form";
import { DataTable } from "@/components/app/data-table";
import { PageHeader, Section } from "@/components/app/page-header";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { LoadError } from "@/components/app/load-error";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";
import { metricLabel } from "@/lib/metrics";
import type { CacheStats, MetricsSnapshot } from "@/lib/types";

export const metadata: Metadata = { title: "Cache & Performance" };

export default async function CachePage() {
  const [statsResult, metricsResult] = await Promise.all([
    load(apiFetch<CacheStats>("/api/v1/cache/stats")),
    load(apiFetch<MetricsSnapshot>("/api/v1/metrics")),
  ]);
  const metrics = metricsResult.ok ? metricsResult.data : null;
  const durationRows = metrics ? Object.entries(metrics.durations) : [];

  return (
    <div className="space-y-6">
      <PageHeader title="Cache & Performance" description="How much is cached, how many checks are made and how long they take." />

      <div className="grid items-start gap-4 sm:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Cache</CardTitle>
          </CardHeader>
          <CardContent>
            {!statsResult.ok ? (
              statsResult.status === 503 ? (
                <Alert>
                  <AlertTitle>Not configured</AlertTitle>
                  <AlertDescription>No Redis cache is configured for this deployment.</AlertDescription>
                </Alert>
              ) : (
                <LoadError
                  title="Unavailable"
                  result={statsResult}
                  forbidden="You need system#auditor (or higher) to view cache stats."
                />
              )
            ) : (
              <p className="tabular-nums">
                <span className="font-medium">{statsResult.data.key_count?.toLocaleString("en") ?? "—"}</span>{" "}
                {statsResult.data.key_count === 1 ? "decision" : "decisions"} cached in Redis
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Since the API started</CardTitle>
          </CardHeader>
          <CardContent>
            {metrics ? (
              <ul className="space-y-2.5 tabular-nums">
                {Object.entries(metrics.counters).map(([name, value]) => (
                  <li key={name} className="flex justify-between gap-2">
                    <span title={name}>{metricLabel(name)}</span>
                    <span className="font-medium">{value.toLocaleString("en")}</span>
                  </li>
                ))}
                {Object.keys(metrics.counters).length === 0 ? (
                  <li className="text-muted-foreground">Nothing counted yet.</li>
                ) : null}
              </ul>
            ) : !metricsResult.ok ? (
              <LoadError title="Couldn't load metrics" result={metricsResult} />
            ) : null}
          </CardContent>
        </Card>
      </div>

      <Section title="Latency">
        <DataTable
          columns={[
            { header: "Metric", cell: (row: [string, { count: number; sum: number; avg: number }]) => <span title={row[0]}>{metricLabel(row[0])}</span> },
            { header: "Count", cell: (row) => row[1].count },
            { header: "Avg (ms)", cell: (row) => row[1].avg.toFixed(2) },
            { header: "Total (ms)", cell: (row) => row[1].sum.toFixed(2) },
          ]}
          rows={durationRows}
          rowKey={(row) => row[0]}
          emptyIcon={Gauge}
          emptyMessage="No requests timed yet."
        />
      </Section>

      <Card>
        <CardHeader>
          <CardTitle>Invalidate cached decisions</CardTitle>
          <CardDescription>
            The next check asks OpenFGA again. Nobody&apos;s access changes.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <CacheInvalidateForm />
        </CardContent>
      </Card>
    </div>
  );
}
