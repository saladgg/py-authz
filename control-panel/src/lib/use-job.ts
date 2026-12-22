"use client";

import { useEffect, useState } from "react";

import type { ReadResult } from "./client-fetch";
import type { MigrationJob } from "./types";

const TERMINAL_STATUSES = new Set(["succeeded", "partial", "failed", "cancelled"]);
const POLL_INTERVAL_MS = 2000;
/** Stop polling after this long (REL3-3) — a job orphaned by a crash is
 * settled by the API's startup reaper, not by polling it forever. */
const MAX_POLL_MS = 10 * 60 * 1000;

/** Follow a background job until it finishes. `read` must be a stable
 * reference (a module-level function from `client-fetch`). */
export function useJob(
  initialJob: MigrationJob,
  read: (jobId: string) => Promise<ReadResult<MigrationJob>>,
) {
  const [job, setJob] = useState(initialJob);
  const [gaveUp, setGaveUp] = useState(false);

  useEffect(() => {
    if (TERMINAL_STATUSES.has(job.status) || gaveUp) return;

    const startedAt = Date.now();
    const interval = setInterval(async () => {
      if (Date.now() - startedAt > MAX_POLL_MS) {
        clearInterval(interval);
        setGaveUp(true);
        return;
      }
      const result = await read(job.id);
      if (result.success) setJob(result.data);
    }, POLL_INTERVAL_MS);

    return () => clearInterval(interval);
  }, [job.id, job.status, gaveUp, read]);

  return { job, gaveUp, finished: TERMINAL_STATUSES.has(job.status) };
}
