"use client";

import { Plus } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { SecretRevealOnce } from "@/components/app/secret-reveal-once";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { createServiceAccount } from "@/lib/actions";

/** Mirrors the backend's closed `Scope` enum (`py_authz/control_plane/
 * scopes.py`, SEC3-1) — an unknown scope is rejected with a 422. A scope
 * is only a ceiling: the account still needs an RBAC role (granted on the
 * Operators & Roles screen) for any route to succeed. */
const SCOPES: { resource: string; label: string; actions: ("read" | "write")[] }[] = [
  { resource: "tenants", label: "Tenants", actions: ["read", "write"] },
  { resource: "models", label: "Models", actions: ["read", "write"] },
  { resource: "migrations", label: "Migrations", actions: ["read", "write"] },
  { resource: "tuples", label: "Relationships", actions: ["read", "write"] },
  { resource: "service_accounts", label: "Service accounts", actions: ["read", "write"] },
  { resource: "operators", label: "Operators and roles", actions: ["read", "write"] },
  { resource: "cache", label: "Cache", actions: ["read", "write"] },
  { resource: "audit", label: "Audit log", actions: ["read"] },
  { resource: "metrics", label: "Metrics", actions: ["read"] },
  { resource: "identity", label: "Keycloak users and groups", actions: ["write"] },
];

export function CreateServiceAccountDialog() {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [scopes, setScopes] = useState<Set<string>>(new Set());
  const [pending, setPending] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);

  function reset() {
    setName("");
    setDescription("");
    setScopes(new Set());
    setSecret(null);
  }

  function toggle(scope: string, on: boolean) {
    setScopes((prev) => {
      const next = new Set(prev);
      if (on) next.add(scope);
      else next.delete(scope);
      return next;
    });
  }

  async function handleSubmit() {
    setPending(true);
    try {
      const result = await createServiceAccount({
        name: name.trim(),
        description,
        scopes: Array.from(scopes),
      });
      if (result.success) {
        setSecret(result.data.secret);
        toast.success(`Service account "${result.data.name}" created.`);
      } else {
        toast.error(result.error);
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        if (!next) reset();
      }}
    >
      <DialogTrigger render={<Button />}>
        <Plus className="size-4" />
        New service account
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        {secret ? (
          <>
            <DialogHeader>
              <DialogTitle>Service account created</DialogTitle>
            </DialogHeader>
            <SecretRevealOnce secret={secret} />
            <DialogFooter>
              <Button onClick={() => setOpen(false)}>Done</Button>
            </DialogFooter>
          </>
        ) : (
          <>
            <DialogHeader>
              <DialogTitle>New service account</DialogTitle>
              <DialogDescription>
                For automation — CI pipelines, backing services — not a human operator.
              </DialogDescription>
            </DialogHeader>
            <div className="grid gap-4">
              <div className="grid gap-2">
                <Label htmlFor="sa-name">Name</Label>
                <Input id="sa-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="ci-bot" />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="sa-description">Description (optional)</Label>
                <Textarea
                  id="sa-description"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  rows={2}
                />
              </div>
              <div role="group" aria-labelledby="sa-scopes" aria-describedby="sa-scopes-hint" className="grid gap-2">
                <div className="space-y-1">
                  <Label id="sa-scopes">Scopes</Label>
                  <p id="sa-scopes-hint" className="text-muted-foreground">
                    The most this account can do. It also needs a role, given under Operators &amp; Roles.
                  </p>
                </div>
                <div className="divide-y rounded-lg border">
                  {SCOPES.map(({ resource, label, actions }) => (
                    <div key={resource} className="grid grid-cols-[1fr_4.5rem_4.5rem] items-center gap-2 pl-3">
                      <span className="py-2">{label}</span>
                      {(["read", "write"] as const).map((action) => {
                        const scope = `${resource}:${action}`;
                        if (!actions.includes(action)) return <span key={action} />;
                        return (
                          <label key={action} className="flex min-h-9 items-center gap-2 pointer-coarse:min-h-11">
                            <Checkbox
                              aria-label={scope}
                              checked={scopes.has(scope)}
                              onCheckedChange={(checked) => toggle(scope, Boolean(checked))}
                            />
                            {action === "read" ? "Read" : "Write"}
                          </label>
                        );
                      })}
                    </div>
                  ))}
                </div>
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setOpen(false)} disabled={pending}>
                Cancel
              </Button>
              <Button onClick={handleSubmit} pending={pending} disabled={!name.trim()}>
                Create
              </Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}
