"use client";

import { ListFilter, X } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { useState, useTransition } from "react";

import { Field, SelectField } from "@/components/app/field";
import { Button } from "@/components/ui/button";

const DECISIONS = [
  { value: "any", label: "Allowed or denied" },
  { value: "true", label: "Allowed only" },
  { value: "false", label: "Denied only" },
];
const FIELDS = ["tenant_id", "user_id", "action", "resource"] as const;

export function AuditFilterBar() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [pending, startTransition] = useTransition();

  const [values, setValues] = useState(
    () => Object.fromEntries(FIELDS.map((f) => [f, searchParams.get(f) ?? ""])) as Record<(typeof FIELDS)[number], string>,
  );
  const [allowed, setAllowed] = useState(searchParams.get("allowed") ?? "any");
  const filtered = [...FIELDS, "allowed"].some((f) => searchParams.get(f));

  const field = (name: (typeof FIELDS)[number]) => ({
    value: values[name],
    onChange: (value: string) => setValues((prev) => ({ ...prev, [name]: value })),
  });

  function applyFilters() {
    const params = new URLSearchParams();
    for (const name of FIELDS) if (values[name].trim()) params.set(name, values[name].trim());
    if (allowed !== "any") params.set("allowed", allowed);
    startTransition(() => router.push(params.size ? `/audit?${params}` : "/audit"));
  }

  return (
    <form
      role="search"
      aria-label="Filter the audit log"
      onSubmit={(e) => {
        e.preventDefault();
        applyFilters();
      }}
      className="space-y-4 rounded-lg border bg-card p-4"
    >
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <Field label="Tenant ID" {...field("tenant_id")} placeholder="acme-corp" />
        <Field label="User ID" {...field("user_id")} placeholder="user:alice" />
        <Field label="Action" {...field("action")} placeholder="viewer" />
        <Field label="Resource" {...field("resource")} placeholder="document:roadmap" />
        <SelectField label="Decision" value={allowed} onChange={setAllowed} options={DECISIONS} />
      </div>
      <div className="flex gap-2">
        <Button type="submit" pending={pending}>
          {pending ? null : <ListFilter />}
          Filter
        </Button>
        {filtered ? (
          <Button variant="ghost" onClick={() => startTransition(() => router.push("/audit"))}>
            <X />
            Clear filters
          </Button>
        ) : null}
      </div>
    </form>
  );
}
