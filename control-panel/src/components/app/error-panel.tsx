"use client";

import { LogOut, RotateCw } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

/**
 * Body of the error boundaries (DX3-13): what went wrong, a retry, and a
 * way to sign out that doesn't depend on the (possibly broken) shell.
 * Server errors arrive with only a `digest` in production — the detail
 * stays in the server logs, matched by that ID.
 */
export function ErrorPanel({ error, retry }: { error: unknown; retry: () => void }) {
  const digest =
    error && typeof error === "object" && "digest" in error && typeof error.digest === "string"
      ? error.digest
      : null;
  return (
    <div className="mx-auto w-full max-w-lg py-10">
      <Alert variant="destructive">
        <AlertTitle>Something went wrong loading this screen</AlertTitle>
        <AlertDescription>
          The control-plane API may be unavailable. Try again, or sign out and back in.
          {digest ? (
            <span className="mt-2 block font-mono text-xs">Error ID: {digest}</span>
          ) : null}
        </AlertDescription>
      </Alert>
      <div className="mt-4 flex gap-2">
        <Button onClick={() => retry()}>
          <RotateCw className="size-4" />
          Try again
        </Button>
        {/* Sign-out is a same-origin POST (SEC3-12). */}
        <form action="/api/auth/logout" method="post">
          <Button type="submit" variant="outline">
            <LogOut />
            Sign out
          </Button>
        </form>
      </div>
    </div>
  );
}
