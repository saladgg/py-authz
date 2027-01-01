import "server-only";

import { apiFetch } from "./api";
import { load } from "./load";
import type { ListResponse, Operator, ServiceAccount } from "./types";

/** The API's per-request cap (`MAX_PAGE_SIZE`). */
const PAGE = 500;
/** Safety stop; anyone past it is shown by ID. */
const LIMIT = 5000;

/**
 * Principal ID (`user:<sub>`) to email, for showing who did something.
 * Names are a nicety: if they can't be loaded, callers show the ID.
 */
export async function loadOperatorEmails(): Promise<Map<string, string>> {
  const emails = new Map<string, string>();
  for (let offset = 0; offset < LIMIT; offset += PAGE) {
    const page = await load(
      apiFetch<ListResponse<Operator>>("/api/v1/operators", {
        searchParams: { limit: PAGE, offset },
      }),
    );
    if (!page.ok) break;
    for (const o of page.data.items) if (o.email) emails.set(`user:${o.subject}`, o.email);
    if (page.data.items.length < PAGE) break;
  }
  return emails;
}

/** `loadOperatorEmails()` plus service accounts' names, by principal ID. */
export async function loadPrincipalNames(): Promise<Map<string, string>> {
  const [names, accounts] = await Promise.all([
    loadOperatorEmails(),
    load(apiFetch<ListResponse<ServiceAccount>>("/api/v1/service-accounts")),
  ]);
  if (accounts.ok) {
    for (const a of accounts.data.items) names.set(`service_account:${a.id}`, a.name);
  }
  return names;
}
