"use client";

import { ErrorPanel } from "@/components/app/error-panel";

/**
 * Catches failures in the `(app)` layout itself — `(app)/error.tsx` only
 * wraps that layout's children, not the layout (e.g. `GET /auth/me`
 * failing with a 5xx). The root layout still renders, so styles apply.
 */
export default function RootError({ error, retry }: { error: unknown; retry: () => void }) {
  return (
    <main className="flex flex-1 p-4">
      <ErrorPanel error={error} retry={retry} />
    </main>
  );
}
