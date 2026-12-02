import Link from "next/link";

import { Button } from "@/components/ui/button";

export default function NotFound() {
  return (
    <main className="flex flex-1 flex-col items-center justify-center gap-4 p-4 text-center">
      <h1 className="text-lg font-semibold">Page not found</h1>
      <p className="text-sm text-muted-foreground">There&apos;s nothing at this address.</p>
      <Button variant="outline" render={<Link href="/dashboard" />}>
        Back to the dashboard
      </Button>
    </main>
  );
}
