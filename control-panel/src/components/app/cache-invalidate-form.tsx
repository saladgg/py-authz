"use client";

import { Eraser } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Field } from "@/components/app/field";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { invalidateCache } from "@/lib/actions";

type Mode = "tenant" | "user" | "key";

export function CacheInvalidateForm() {
  const [mode, setMode] = useState<Mode>("tenant");
  const [key, setKey] = useState("");
  const [tenantId, setTenantId] = useState("");
  const [userId, setUserId] = useState("");
  const [pending, setPending] = useState(false);

  const target = { tenant: tenantId, user: userId, key }[mode];

  async function handleSubmit() {
    setPending(true);
    try {
      const result = await invalidateCache(
        mode === "key"
          ? { key }
          : mode === "user"
            ? { userId, tenantId: tenantId || undefined }
            : { tenantId },
      );
      if (result.success) {
        toast.success(
          typeof result.data.deleted === "number"
            ? `Invalidated ${result.data.deleted} cached ${result.data.deleted === 1 ? "decision" : "decisions"}.`
            : "Invalidated.",
        );
      } else {
        toast.error(result.error);
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (target.trim()) void handleSubmit();
      }}
      className="space-y-4"
    >
      <Tabs value={mode} onValueChange={(value) => setMode(value as Mode)}>
        <TabsList aria-label="What to invalidate">
          <TabsTrigger value="tenant">By tenant</TabsTrigger>
          <TabsTrigger value="user">By user</TabsTrigger>
          <TabsTrigger value="key">By key</TabsTrigger>
        </TabsList>
        <TabsContent value="tenant" className="max-w-md pt-3">
          <Field label="Tenant ID" value={tenantId} onChange={setTenantId} placeholder="acme-corp" />
        </TabsContent>
        <TabsContent value="user" className="grid max-w-3xl gap-4 pt-3 sm:grid-cols-2">
          <Field label="User ID" value={userId} onChange={setUserId} placeholder="user:alice" />
          <Field
            label="Tenant ID (optional)"
            hint="Leave empty for every tenant."
            value={tenantId}
            onChange={setTenantId}
            placeholder="acme-corp"
          />
        </TabsContent>
        <TabsContent value="key" className="max-w-md pt-3">
          <Field label="Exact cache key" value={key} onChange={setKey} placeholder="opaque key from an audit event" />
        </TabsContent>
      </Tabs>
      <Button type="submit" variant="outline" pending={pending} disabled={!target.trim()}>
        {pending ? null : <Eraser />}
        Invalidate
      </Button>
    </form>
  );
}
