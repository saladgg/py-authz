"use client";

import { ShieldPlus, Users } from "lucide-react";
import { useEffect, useId, useState } from "react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/app/confirm-dialog";
import { DataTable } from "@/components/app/data-table";
import { Field, SelectField } from "@/components/app/field";
import { PrincipalName } from "@/components/app/principal-name";
import { RoleBadge } from "@/components/app/status-badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { grantRole, revokeRole } from "@/lib/actions";
import { listRoles } from "@/lib/client-fetch";
import { ROLE_LABELS } from "@/lib/rbac";
import type { Role, RoleGrant, SubjectKind } from "@/lib/types";

/** Each role includes everything after it (`rbac_model.py`). */
const ROLES = (["owner", "admin", "operator", "auditor", "viewer"] as const).map((role) => ({
  value: role as Role,
  label: ROLE_LABELS[role],
}));
const SUBJECT_KINDS: { value: SubjectKind; label: string }[] = [
  { value: "user", label: "Operator" },
  { value: "service_account", label: "Service account" },
];

interface RolesPanelProps {
  tenantIds: string[];
  /** Principal ID to email or account name. */
  names: ReadonlyMap<string, string>;
}

export function RolesPanel({ tenantIds, names }: RolesPanelProps) {
  return (
    <Tabs defaultValue="system">
      <TabsList>
        <TabsTrigger value="system">System roles</TabsTrigger>
        <TabsTrigger value="tenant">Tenant roles</TabsTrigger>
      </TabsList>
      <TabsContent value="system" className="pt-4">
        <ScopeGrants scope="system" names={names} />
      </TabsContent>
      <TabsContent value="tenant" className="pt-4">
        <ScopeGrants scope="tenant" tenantIds={tenantIds} names={names} />
      </TabsContent>
    </Tabs>
  );
}

/** Role tuples come back as `user:<sub>` or `service_account:<sa_id>`;
 * the API takes the bare id plus a `subject_kind`. */
function parseSubject(subject: string): { kind: SubjectKind; id: string } {
  if (subject.startsWith("service_account:")) {
    return { kind: "service_account", id: subject.slice("service_account:".length) };
  }
  return { kind: "user", id: subject.replace(/^user:/, "") };
}

function ScopeGrants({
  scope,
  tenantIds,
  names,
}: {
  scope: "system" | "tenant";
  tenantIds?: string[];
  names: ReadonlyMap<string, string>;
}) {
  const [tenantId, setTenantId] = useState(tenantIds?.[0] ?? "");
  const [grants, setGrants] = useState<RoleGrant[]>([]);
  const [loading, setLoading] = useState(true);
  const [subject, setSubject] = useState("");
  const [subjectKind, setSubjectKind] = useState<SubjectKind>("user");
  const [role, setRole] = useState<Role>("auditor");
  const [pending, setPending] = useState(false);

  const suggestions = useId();
  const principal = (id: string) => `${subjectKind}:${id.trim()}`;
  const activeTenantId = scope === "tenant" ? tenantId : undefined;
  const ready = scope === "system" || Boolean(activeTenantId);

  useEffect(() => {
    if (!ready) return;
    // A loading flag set right before an async fetch, cleared in
    // `.finally()`, is the standard shape for this — the newer
    // `set-state-in-effect` lint rule flags any synchronous `setState`
    // in an effect body on general principle, but there's no external-
    // system subscription to restructure this into here.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setLoading(true);
    listRoles(scope, activeTenantId)
      .then((result) => {
        if (result.success) setGrants(result.data.items);
        else toast.error(result.error);
      })
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scope, activeTenantId]);

  async function refetch() {
    const result = await listRoles(scope, activeTenantId);
    if (result.success) setGrants(result.data.items);
  }

  async function handleGrant() {
    if (!subject.trim()) return;
    setPending(true);
    try {
      const result = await grantRole({
        subject: subject.trim(),
        subjectKind,
        scope,
        tenantId: activeTenantId,
        role,
      });
      if (result.success) {
        toast.success(`Granted ${role} to ${names.get(principal(subject)) ?? subject.trim()}.`);
        setSubject("");
        await refetch();
      } else {
        toast.error(result.error);
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-4">
      {scope === "tenant" ? (
        <div className="max-w-xs">
          <SelectField
            label="Tenant"
            value={tenantId}
            onChange={setTenantId}
            options={(tenantIds ?? []).map((id) => ({ value: id, label: id }))}
            placeholder="Choose a tenant"
          />
        </div>
      ) : null}

      {ready ? (
        <>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleGrant();
            }}
            className="grid items-start gap-3 sm:grid-cols-2 lg:grid-cols-[11rem_1fr_9rem_auto]"
          >
            <SelectField
              label="Subject type"
              value={subjectKind}
              onChange={(kind) => {
                setSubjectKind(kind);
                setSubject("");
              }}
              options={SUBJECT_KINDS}
            />
            {/* Suggests people by email but fills in their ID: an email isn't
                proof of who someone is, so it's never what gets the role. */}
            <Field
              label={subjectKind === "user" ? "Subject (OIDC sub)" : "Service account ID"}
              value={subject}
              onChange={setSubject}
              list={suggestions}
              placeholder={subjectKind === "user" ? "Type an email or paste an ID" : "Type a name or paste an ID"}
              hint={names.get(principal(subject))}
            />
            <datalist id={suggestions}>
              {[...names]
                .filter(([id]) => id.startsWith(`${subjectKind}:`))
                .map(([id, name]) => (
                  <option key={id} value={id.slice(subjectKind.length + 1)}>
                    {name}
                  </option>
                ))}
            </datalist>
            <SelectField label="Role" value={role} onChange={setRole} options={ROLES} />
            {/* In line with the fields: their labels' height, then theirs. */}
            <Button type="submit" pending={pending} disabled={!subject.trim()} className="lg:mt-5">
              {pending ? null : <ShieldPlus />}
              Grant
            </Button>
          </form>

          {loading ? (
            <div aria-busy="true" className="space-y-2">
              <span className="sr-only">Loading roles…</span>
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-11" />
              ))}
            </div>
          ) : (
          <DataTable
            columns={[
              { header: "Subject", cell: (g: RoleGrant) => <PrincipalName id={g.subject} emails={names} /> },
              { header: "Role", cell: (g: RoleGrant) => <RoleBadge role={g.role} /> },
              {
                header: "Actions",
                actions: true,
                cell: (g: RoleGrant) => (
                  <ConfirmDialog
                    triggerElement={<Button variant="destructive-outline" size="sm" />}
                    triggerLabel="Revoke"
                    title={`Revoke ${g.role} from ${names.get(g.subject) ?? g.subject}?`}
                    description={`This removes their ${scope === "system" ? "system-wide" : `tenant:${activeTenantId}`} ${g.role} role.`}
                    confirmLabel="Revoke"
                    destructive
                    onConfirm={async () => {
                      const { kind, id } = parseSubject(g.subject);
                      const result = await revokeRole({
                        subject: id,
                        subjectKind: kind,
                        scope,
                        tenantId: activeTenantId,
                        role: g.role,
                      });
                      if (result.success) await refetch();
                      return result;
                    }}
                    successMessage="Role revoked."
                  />
                ),
              },
            ]}
            rows={grants}
            rowKey={(g) => `${g.subject}:${g.role}`}
            emptyIcon={Users}
            emptyMessage="No roles granted at this scope yet."
          />
          )}
        </>
      ) : (
        <p className="text-sm text-muted-foreground">Choose a tenant to manage its roles.</p>
      )}
    </div>
  );
}
