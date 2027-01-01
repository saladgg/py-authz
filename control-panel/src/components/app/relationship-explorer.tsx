"use client";

import { Building2, Network, Search, ShieldMinus, ShieldPlus } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/app/confirm-dialog";
import { DataTable } from "@/components/app/data-table";
import { Field, SelectField } from "@/components/app/field";
import { Button, LinkButton } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { grantTuple, revokeTuple } from "@/lib/actions";
import { listTuples } from "@/lib/client-fetch";
import type { RelationshipTuple } from "@/lib/types";

interface Results {
  /** What was asked, so "Load more" continues that and not the edited form. */
  query: { tenantId: string; user?: string; relation?: string; object?: string };
  tuples: RelationshipTuple[];
  next: string | null;
}

const EMPTY_CHANGE = { user: "", relation: "", objectType: "", objectId: "", reason: "" };

export function RelationshipExplorer({ tenantIds, initialTenantId }: { tenantIds: string[]; initialTenantId?: string }) {
  const [tenantId, setTenantId] = useState(initialTenantId ?? tenantIds[0] ?? "");
  const [user, setUser] = useState("");
  const [relation, setRelation] = useState("");
  const [objectFilter, setObjectFilter] = useState("");
  const [results, setResults] = useState<Results | null>(null);
  const [loading, setLoading] = useState(false);

  const [change, setChange] = useState(EMPTY_CHANGE);
  const [granting, setGranting] = useState(false);
  const complete = Boolean(tenantId) && Object.values(change).every((value) => value.trim());

  function chooseTenant(next: string) {
    setTenantId(next);
    setResults(null); // the other tenant's
  }

  async function search(query: Results["query"], after?: Results) {
    setLoading(true);
    try {
      const { tenantId: tenant, ...filters } = query;
      const result = await listTuples(tenant, { ...filters, continuation_token: after?.next ?? undefined });
      if (result.success) {
        setResults({
          query,
          tuples: [...(after?.tuples ?? []), ...result.data.tuples],
          next: result.data.continuation_token || null,
        });
      } else {
        toast.error(result.error);
      }
    } finally {
      setLoading(false);
    }
  }

  const runSearch = () =>
    search({
      tenantId,
      user: user.trim() || undefined,
      relation: relation.trim() || undefined,
      object: objectFilter.trim() || undefined,
    });

  async function apply(action: typeof grantTuple) {
    const result = await action({
      tenantId,
      user: change.user.trim(),
      relation: change.relation.trim(),
      objectType: change.objectType.trim(),
      objectId: change.objectId.trim(),
      reason: change.reason.trim(),
    });
    if (result.success) {
      setChange((prev) => ({ ...prev, reason: "" }));
      if (results) void search(results.query);
    }
    return result;
  }

  async function handleGrant() {
    setGranting(true);
    try {
      const result = await apply(grantTuple);
      if (result.success) toast.success("Granted.");
      else toast.error(result.error);
    } finally {
      setGranting(false);
    }
  }

  const changeField = (name: keyof typeof change) => ({
    value: change[name],
    onChange: (value: string) => setChange((prev) => ({ ...prev, [name]: value })),
  });

  if (tenantIds.length === 0 && !initialTenantId) {
    return (
      <DataTable
        columns={[]}
        rows={[]}
        rowKey={String}
        emptyIcon={Building2}
        emptyMessage="Relationships belong to a tenant, and there are no tenants yet."
        emptyAction={<LinkButton href="/tenants">Go to tenants</LinkButton>}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="max-w-xs">
        <SelectField
          label="Tenant"
          value={tenantId}
          onChange={chooseTenant}
          // A link here can name a tenant that isn't in the list (any more).
          options={[...new Set([...(tenantId ? [tenantId] : []), ...tenantIds])]
            .sort()
            .map((id) => ({ value: id, label: id }))}
          placeholder="Choose a tenant"
        />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Search</CardTitle>
          <CardDescription className="max-w-[70ch]">
            Fill in relation and object to see who has access, or only the user to see what they hold.
            Leave everything empty to list it all.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form
            role="search"
            aria-label="Search relationships"
            onSubmit={(e) => {
              e.preventDefault();
              void runSearch();
            }}
            className="grid items-end gap-3 sm:grid-cols-2 lg:grid-cols-[1fr_1fr_1fr_auto]"
          >
            <Field label="User" value={user} onChange={setUser} placeholder="user:alice" />
            <Field label="Relation" value={relation} onChange={setRelation} placeholder="viewer" />
            <Field label="Object" value={objectFilter} onChange={setObjectFilter} placeholder="document:roadmap" />
            <Button type="submit" pending={loading} disabled={!tenantId}>
              {loading ? null : <Search />}
              Search
            </Button>
          </form>

          <DataTable
            columns={[
              { header: "User", cell: (t: RelationshipTuple) => <code className="text-xs">{t.user}</code> },
              { header: "Relation", cell: (t: RelationshipTuple) => <code className="text-xs">{t.relation}</code> },
              { header: "Object", cell: (t: RelationshipTuple) => <code className="text-xs">{t.object}</code> },
            ]}
            rows={results?.tuples ?? []}
            rowKey={(t) => `${t.user}|${t.relation}|${t.object}`}
            emptyIcon={results ? Network : Search}
            emptyMessage={results ? "No relationship matches that search." : "Run a search to see results."}
          />
          {results && results.tuples.length > 0 ? (
            <div className="flex items-center justify-between gap-2" aria-live="polite">
              <p className="text-muted-foreground">
                {results.tuples.length} shown{results.next ? ", there are more" : ""}
              </p>
              {results.next ? (
                <Button variant="outline" size="sm" pending={loading} onClick={() => search(results.query, results)}>
                  Load more
                </Button>
              ) : null}
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Grant or revoke by hand</CardTitle>
          <CardDescription>Takes effect immediately, and is recorded in the audit log with your reason.</CardDescription>
        </CardHeader>
        <CardContent>
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              if (complete) void handleGrant();
            }}
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="User" {...changeField("user")} placeholder="user:alice" />
              <Field label="Relation" {...changeField("relation")} placeholder="viewer" />
              <Field label="Object type" {...changeField("objectType")} placeholder="document" />
              <Field label="Object ID" {...changeField("objectId")} placeholder="roadmap" />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="reason">Reason</Label>
              <Textarea
                id="reason"
                value={change.reason}
                maxLength={2000}
                onChange={(e) => changeField("reason").onChange(e.target.value)}
                placeholder="e.g. Holiday cover, ticket OPS-123"
                rows={2}
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" pending={granting} disabled={!complete}>
                {granting ? null : <ShieldPlus />}
                Grant
              </Button>
              <ConfirmDialog
                triggerElement={<Button variant="destructive-outline" disabled={!complete || granting} />}
                triggerLabel={
                  <>
                    <ShieldMinus />
                    Revoke
                  </>
                }
                title="Revoke this relationship?"
                description={
                  <>
                    <code className="wrap-anywhere text-foreground">
                      {change.user} {change.relation} {change.objectType}:{change.objectId}
                    </code>{" "}
                    is removed from {tenantId}. They may still have access through another relationship.
                  </>
                }
                confirmLabel="Revoke"
                destructive
                onConfirm={() => apply(revokeTuple)}
                successMessage="Revoked."
              />
              {complete ? null : <p className="text-muted-foreground">Fill in every field first.</p>}
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
