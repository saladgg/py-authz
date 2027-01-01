import { SearchX } from "lucide-react";

import { LinkButton } from "@/components/ui/button";

export default function NotFound() {
  return (
    <main className="flex flex-1 flex-col items-center justify-center gap-4 p-4 text-center">
      <SearchX className="size-8 text-muted-foreground" />
      <h1 className="text-lg font-semibold">Page not found</h1>
      <p className="text-sm text-muted-foreground">There&apos;s nothing at this address.</p>
      <LinkButton variant="outline" href="/dashboard">
        Back to the dashboard
      </LinkButton>
    </main>
  );
}
