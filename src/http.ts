/** Error from an upstream data source. Lets callers fail-closed deliberately. */
export class SourceError extends Error {
  constructor(
    public source: string,
    message: string,
    public status?: number,
    public cause?: unknown
  ) {
    super(message);
    this.name = "SourceError";
  }
}

interface FetchOpts {
  source: string;
  method?: "GET" | "POST";
  body?: unknown;
  headers?: Record<string, string>;
  timeoutMs?: number;
}

const DEFAULT_TIMEOUT = 8000;
const MAX_RETRY_AFTER_MS = 5000;

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * Fetch JSON with a timeout and a single retry on transient failure (network,
 * 5xx, 429-with-Retry-After). Returns `null` ONLY on 404 (a real "not found"
 * signal). Throws `SourceError` on any other failure so callers can fail-closed.
 */
export async function fetchJSON<T>(url: string, opts: FetchOpts): Promise<T | null> {
  const { source, method = "GET", body, headers = {}, timeoutMs = DEFAULT_TIMEOUT } = opts;

  for (let attempt = 0; attempt < 2; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method,
        signal: controller.signal,
        headers: {
          accept: "application/json",
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });

      if (res.status === 404) return null;

      if (res.status === 429 && attempt === 0) {
        const retryAfter = Number(res.headers.get("retry-after"));
        const waitMs = Number.isFinite(retryAfter) ? Math.min(retryAfter * 1000, MAX_RETRY_AFTER_MS) : 500;
        await sleep(waitMs);
        continue;
      }

      if (res.status >= 500 && attempt === 0) {
        await sleep(300);
        continue;
      }

      if (!res.ok) {
        throw new SourceError(source, `${source} returned HTTP ${res.status}`, res.status);
      }

      return (await res.json()) as T;
    } catch (err) {
      if (err instanceof SourceError) throw err;
      // Network error / abort / parse error: retry once, then fail-closed.
      if (attempt === 0) {
        await sleep(300);
        continue;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new SourceError(source, `${source} unreachable: ${msg}`, undefined, err);
    } finally {
      clearTimeout(timer);
    }
  }
  // Unreachable in practice; the loop either returns or throws.
  throw new SourceError(source, `${source} unreachable after retries`);
}
