import "server-only";

import { apiFetch, requireSession } from "./api";
import { load } from "./load";
import { cachedNames } from "./name-cache";
import type { ListResponse, Operator, ServiceAccount } from "./types";

/** The API's per-request cap (`MAX_PAGE_SIZE`). */
const PAGE = 500;
/** Safety stop; anyone past it is shown by ID. */
const LIMIT = 5000;

/**
 * Principal ID (`user:<sub>`) to email, for showing who did something.
 * Names are a nicety: if they can't be loaded, callers show the ID.
 */
export async function loadOperatorEmails(): Promise<ReadonlyMap<string, string>> {
  const session = await requireSession();
  return cachedNames(session.accessToken, "operators", async () => {
    const names = new Map<string, string>();
    for (let offset = 0; offset < LIMIT; offset += PAGE) {
      const page = await load(
        apiFetch<ListResponse<Operator>>("/api/v1/operators", {
          session,
          searchParams: { limit: PAGE, offset },
        }),
      );
      if (!page.ok) return { names, complete: false };
      for (const o of page.data.items) if (o.email) names.set(`user:${o.subject}`, o.email);
      if (page.data.items.length < PAGE) break;
    }
    return { names, complete: true };
  });
}

async function loadServiceAccountNames(): Promise<ReadonlyMap<string, string>> {
  const session = await requireSession();
  return cachedNames(session.accessToken, "service-accounts", async () => {
    const accounts = await load(
      apiFetch<ListResponse<ServiceAccount>>("/api/v1/service-accounts", { session }),
    );
    return accounts.ok
      ? {
          names: new Map(accounts.data.items.map((a) => [`service_account:${a.id}`, a.name])),
          complete: true,
        }
      : { names: new Map(), complete: false };
  });
}

/** `loadOperatorEmails()` plus service accounts' names, by principal ID. */
export async function loadPrincipalNames(): Promise<ReadonlyMap<string, string>> {
  const [operators, accounts] = await Promise.all([loadOperatorEmails(), loadServiceAccountNames()]);
  return new Map([...operators, ...accounts]);
}
