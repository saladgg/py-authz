"use client";

import { useSyncExternalStore } from "react";

const subscribe = () => () => {};

/**
 * A moment, in the viewer's own locale and time zone. The server knows
 * neither, so it renders UTC and says so; the browser replaces that while
 * hydrating.
 */
export function Timestamp({ value, empty = "—" }: { value: string | null | undefined; empty?: string }) {
  const text = useSyncExternalStore(
    subscribe,
    () => (value ? new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" }) : ""),
    () => (value ? `${value.slice(0, 19).replace("T", " ")} UTC` : ""),
  );
  if (!value) return <span className="text-muted-foreground">{empty}</span>;
  return (
    <time dateTime={value} title={value}>
      {text}
    </time>
  );
}
