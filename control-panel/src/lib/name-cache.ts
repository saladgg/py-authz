import "server-only";

type Names = Map<string, string>;

/** Long enough to cover moving between screens, short enough that someone
 * who just signed in for the first time is soon shown by name. */
const MAX_AGE_MS = 60_000;

/** Through `globalThis` because Next bundles pages and Server Actions
 * separately, each with its own copy of this module. */
const shared = globalThis as typeof globalThis & { __cpNames?: Map<string, Promise<Names>> };
const cache = (shared.__cpNames ??= new Map<string, Promise<Names>>());

/**
 * `load()`'s names, kept for a minute per access token: what one person may
 * see is never shown to another. Incomplete results aren't kept.
 */
export async function cachedNames(
  accessToken: string,
  what: string,
  load: () => Promise<{ names: Names; complete: boolean }>,
): Promise<Names> {
  const key = `${what}:${accessToken}`;
  const known = cache.get(key);
  if (known) return known;

  const forget = () => {
    if (cache.get(key) === loading) cache.delete(key);
  };
  const loading: Promise<Names> = load().then(
    ({ names, complete }) => {
      if (complete) setTimeout(forget, MAX_AGE_MS).unref();
      else forget();
      return names;
    },
    (error: unknown) => {
      forget();
      throw error;
    },
  );
  cache.set(key, loading);
  return loading;
}

/** After any change made here, so a new account shows its name at once. */
export function forgetNames(): void {
  cache.clear();
}
