"use client";

import { ErrorPanel } from "@/components/app/error-panel";

/** A page under the app shell failed; the shell (nav, sign-out) stays up. */
export default function AppError({ error, retry }: { error: unknown; retry: () => void }) {
  return <ErrorPanel error={error} retry={retry} />;
}
