/**
 * Dev-only: refresh weekly-download counts for the bundled popular-package list.
 * NOT a server tool and never run at runtime — keeps the committed list auditable.
 *
 *   pnpm refresh-popular
 *
 * To add NEW popular packages, append their names to popular-packages.json (weekly
 * optional) and re-run; this fills in / updates the weekly counts and re-sorts.
 */
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA = path.join(__dirname, "..", "src", "ecosystems", "npm", "data", "popular-packages.json");

interface Entry {
  name: string;
  weekly?: number;
}

async function weeklyDownloads(name: string): Promise<number | null> {
  try {
    const res = await fetch(`https://api.npmjs.org/downloads/point/last-week/${name}`);
    if (!res.ok) return null;
    const data = (await res.json()) as { downloads?: number };
    return typeof data.downloads === "number" ? data.downloads : null;
  } catch {
    return null;
  }
}

async function mapWithConcurrency<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  async function worker() {
    while (i < items.length) {
      const idx = i++;
      out[idx] = await fn(items[idx]);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

async function main() {
  const entries = JSON.parse(await fs.readFile(DATA, "utf-8")) as Entry[];
  console.log(`Refreshing weekly downloads for ${entries.length} packages...`);

  const refreshed = await mapWithConcurrency(entries, 8, async (e) => {
    const weekly = await weeklyDownloads(e.name);
    return { name: e.name, weekly: weekly ?? e.weekly };
  });

  refreshed.sort((a, b) => (b.weekly ?? 0) - (a.weekly ?? 0));

  await fs.writeFile(DATA, JSON.stringify(refreshed, null, 2) + "\n", "utf-8");
  const missing = refreshed.filter((e) => e.weekly == null).map((e) => e.name);
  console.log(`Wrote ${refreshed.length} entries to ${DATA}.`);
  if (missing.length) console.warn(`No download data for: ${missing.join(", ")}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
