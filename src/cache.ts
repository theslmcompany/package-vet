/** Per-process in-memory memo with TTL. Bounds upstream calls within a run. */
interface Entry {
  expires: number;
  value: Promise<unknown>;
}

const store = new Map<string, Entry>();

export const TTL = {
  REGISTRY: 10 * 60_000,
  DOWNLOADS: 60 * 60_000,
  VULNS: 10 * 60_000,
  POPULAR: 60 * 60_000,
} as const;

/**
 * Memoize an async producer under `key` for `ttlMs`. Stores the in-flight
 * promise so concurrent callers (batch vetting) share one request. On rejection
 * the entry is dropped so the next caller can retry.
 */
export function memo<T>(key: string, ttlMs: number, fn: () => Promise<T>): Promise<T> {
  const now = Date.now();
  const hit = store.get(key);
  if (hit && hit.expires > now) return hit.value as Promise<T>;

  const value = fn().catch((err) => {
    if (store.get(key)?.value === value) store.delete(key);
    throw err;
  });
  store.set(key, { expires: now + ttlMs, value });
  return value;
}
