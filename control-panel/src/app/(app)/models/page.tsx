import type { Metadata } from "next";
import Link from "next/link";

import { ModelSchemaView, type OpenFgaModel } from "@/components/app/model-schema-view";
import { PageHeader } from "@/components/app/page-header";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { LoadError } from "@/components/app/load-error";
import { apiFetch } from "@/lib/api";
import { load } from "@/lib/load";

export const metadata: Metadata = { title: "Authorization Models" };

export default async function ModelsPage() {
  const model = await load(apiFetch<OpenFgaModel>("/api/v1/models"));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Authorization Models"
        description="The model currently registered in the control-plane API's own process — what the next sync of any tenant would upload."
      />

      <Alert>
        <AlertTitle>Per-tenant sync, history &amp; rollback live on each tenant&apos;s own page</AlertTitle>
        <AlertDescription>
          This screen shows the source-of-truth schema. Open a{" "}
          <Link href="/tenants" className="text-foreground">
            tenant
          </Link>{" "}
          to preview/sync it there, or view that tenant&apos;s version history and roll back.
        </AlertDescription>
      </Alert>

      {model.ok ? (
        <ModelSchemaView model={model.data} />
      ) : (
        <LoadError title="Couldn't load the registered model" result={model} />
      )}
    </div>
  );
}
