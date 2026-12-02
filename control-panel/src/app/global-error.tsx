"use client";

import "./globals.css";

import { ErrorPanel } from "@/components/app/error-panel";

/** Last resort: the root layout itself failed. Renders its own document. */
export default function GlobalError({ error, retry }: { error: unknown; retry: () => void }) {
  return (
    <html lang="en">
      <body className="flex min-h-full flex-col bg-background p-4 text-foreground antialiased">
        <title>Error · py-authz control panel</title>
        <ErrorPanel error={error} retry={retry} />
      </body>
    </html>
  );
}
