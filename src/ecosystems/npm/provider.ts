import semver from "semver";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { fetchJSON, SourceError } from "../../http.js";
import { memo, TTL } from "../../cache.js";
import type {
  EcosystemProvider,
  PackageMeta,
  ParsedDep,
  Severity,
  VersionInfo,
  VersionOps,
  VulnRange,
} from "../../types.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const REGISTRY = "https://registry.npmjs.org";
const DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week";
const AUDIT_BULK = "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk";
const SEARCH = "https://registry.npmjs.org/-/v1/search";

const INSTALL_SCRIPT_KEYS = ["preinstall", "install", "postinstall"];

// --- node-semver bound to our VersionOps seam -------------------------------
export const npmVops: VersionOps = {
  isValid: (v) => semver.valid(v) !== null,
  satisfies: (v, range, opts) =>
    semver.satisfies(v, range, { includePrerelease: opts?.includePrerelease ?? false }),
  isPrerelease: (v) => semver.prerelease(v) !== null,
  rcompare: (a, b) => semver.rcompare(a, b),
};

// --- registry metadata ------------------------------------------------------
interface NpmManifest {
  scripts?: Record<string, string>;
  deprecated?: string | boolean;
}
interface NpmPackument {
  name?: string;
  "dist-tags"?: Record<string, string>;
  versions?: Record<string, NpmManifest>;
  time?: Record<string, string>;
  maintainers?: unknown[];
}

function encodeName(name: string): string {
  // Scoped packages: "@scope/name" -> "@scope%2fname".
  return name.startsWith("@") ? name.replace("/", "%2f") : name;
}

function parseTime(iso: string | undefined): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : t;
}

async function getMeta(name: string): Promise<PackageMeta | null> {
  return memo(`npm:meta:${name}`, TTL.REGISTRY, async () => {
    const data = await fetchJSON<NpmPackument>(`${REGISTRY}/${encodeName(name)}`, { source: "npm registry" });
    if (!data || !data.versions) return null;

    const time = data.time ?? {};
    const versions: VersionInfo[] = [];
    for (const [version, manifest] of Object.entries(data.versions)) {
      const scripts: Record<string, string> = {};
      for (const key of INSTALL_SCRIPT_KEYS) {
        const body = manifest.scripts?.[key];
        if (body) scripts[key] = body;
      }
      versions.push({
        version,
        publishedAt: parseTime(time[version]),
        deprecated: Boolean(manifest.deprecated),
        installScripts: scripts,
      });
    }

    return {
      name,
      versions,
      distTags: data["dist-tags"] ?? {},
      maintainers: Array.isArray(data.maintainers) ? data.maintainers.length : 0,
      createdAt: parseTime(time.created),
    };
  });
}

// --- weekly downloads (popularity) ------------------------------------------
async function getPopularity(name: string): Promise<number | null> {
  return memo(`npm:dl:${name}`, TTL.DOWNLOADS, async () => {
    try {
      const data = await fetchJSON<{ downloads?: number }>(`${DOWNLOADS}/${name}`, {
        source: "npm downloads",
      });
      return data && typeof data.downloads === "number" ? data.downloads : null;
    } catch {
      // Popularity is a non-security signal; unknown is fine, don't fail-closed.
      return null;
    }
  });
}

// --- native advisories (npm audit bulk) -------------------------------------
interface NpmAdvisory {
  id?: number;
  title?: string;
  severity?: string;
  vulnerable_versions?: string;
  cves?: string[];
  url?: string;
  github_advisory_id?: string;
}

function normalizeSeverity(s: string | undefined): Severity {
  switch ((s ?? "").toLowerCase()) {
    case "low":
    case "info":
      return "low";
    case "moderate":
    case "medium":
      return "moderate";
    case "high":
      return "high";
    case "critical":
      return "critical";
    default:
      return "unknown";
  }
}

async function nativeVulns(name: string, versions: string[]): Promise<VulnRange[]> {
  if (!versions.length) return [];
  const data = await fetchJSON<Record<string, NpmAdvisory[]>>(AUDIT_BULK, {
    source: "npm audit",
    method: "POST",
    body: { [name]: versions },
  });
  const advisories = data?.[name] ?? [];
  return advisories
    .filter((a) => a.vulnerable_versions)
    .map((a) => {
      // Prefer the bare GHSA id (also what OSV uses) so cross-source dedupe works.
      const ghsa = a.github_advisory_id ?? a.url?.match(/GHSA-[\w-]+/i)?.[0];
      const primary = ghsa ?? a.url ?? `npm-audit-${a.id ?? "unknown"}`;
      const aliases = [primary, ...(a.cves ?? []), ...(a.url ? [a.url] : [])];
      return {
        kind: "range" as const,
        range: a.vulnerable_versions!,
        severity: normalizeSeverity(a.severity),
        id: primary,
        aliases: Array.from(new Set(aliases)),
        source: "native" as const,
        summary: a.title,
      };
    });
}

// --- dependency-spec classification -----------------------------------------
function splitNameAtVersion(spec: string): { name: string; range: string } {
  // Handles scoped names: "@scope/name@^1" -> name="@scope/name", range="^1".
  const at = spec.lastIndexOf("@");
  if (at <= 0) return { name: spec, range: "" };
  return { name: spec.slice(0, at), range: spec.slice(at + 1) };
}

function parseDepEntry(name: string, spec: string | undefined): ParsedDep {
  const s = (spec ?? "").trim();
  if (s === "" || s === "*") {
    return { kind: "semver", name, range: "*" };
  }
  if (s.startsWith("npm:")) {
    const { name: real, range } = splitNameAtVersion(s.slice(4));
    return { kind: "alias", name: real, range: range || "*", note: `aliased from ${name}` };
  }
  if (s.startsWith("workspace:")) return { kind: "workspace", name, note: "local workspace dependency" };
  if (s.startsWith("file:") || s.startsWith("link:")) return { kind: "file", name, note: "local path dependency" };
  if (/^https?:\/\//.test(s)) return { kind: "url", name, note: "remote URL dependency" };
  if (/^git(\+|:)/.test(s) || /^[\w-]+\/[\w.-]+(#.*)?$/.test(s) || s.endsWith(".git")) {
    return { kind: "git", name, note: "git source dependency" };
  }
  if (/^[a-z][a-z0-9-]*$/i.test(s) && !semver.validRange(s)) {
    return { kind: "tag", name, range: s, note: `dist-tag '${s}'` };
  }
  return { kind: "semver", name, range: semver.validRange(s) ? s : "*" };
}

// --- bundled popular list ---------------------------------------------------
interface PopularEntry {
  name: string;
  weekly?: number;
}

async function loadPopularRaw(): Promise<PopularEntry[]> {
  const candidates = [
    path.join(__dirname, "data", "popular-packages.json"), // dist or src, same dir
    path.join(__dirname, "..", "..", "..", "src", "ecosystems", "npm", "data", "popular-packages.json"),
  ];
  for (const p of candidates) {
    try {
      const text = await fs.readFile(p, "utf-8");
      return JSON.parse(text) as PopularEntry[];
    } catch {
      // try next
    }
  }
  return [];
}

async function popularList(): Promise<{ set: Set<string>; weekly: Map<string, number> }> {
  return memo("npm:popular", TTL.POPULAR, async () => {
    const raw = await loadPopularRaw();
    const set = new Set<string>();
    const weekly = new Map<string, number>();
    for (const e of raw) {
      set.add(e.name);
      if (typeof e.weekly === "number") weekly.set(e.name, e.weekly);
    }
    return { set, weekly };
  });
}

// --- live closest-match search ----------------------------------------------
interface NpmSearchResponse {
  objects?: { package?: { name?: string } }[];
}
async function searchClosest(name: string, size = 5): Promise<{ name: string; weekly: number | null }[]> {
  try {
    const url = `${SEARCH}?text=${encodeURIComponent(name)}&size=${size}`;
    const data = await fetchJSON<NpmSearchResponse>(url, { source: "npm search" });
    const names = (data?.objects ?? [])
      .map((o) => o.package?.name)
      .filter((n): n is string => Boolean(n));
    return names.map((n) => ({ name: n, weekly: null }));
  } catch (err) {
    if (err instanceof SourceError) return [];
    throw err;
  }
}

export const npmProvider: EcosystemProvider = {
  id: "npm",
  osvEcosystem: "npm",
  vops: npmVops,
  getMeta,
  getPopularity,
  nativeVulns,
  parseDepEntry,
  popularList,
  searchClosest,
};
