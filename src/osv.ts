import { fetchJSON } from "./http.js";
import { memo, TTL } from "./cache.js";
import type { Severity, VulnRange } from "./types.js";

// OSV.dev is multi-ecosystem (npm, PyPI, crates.io, Go, Maven, ...). The vuln
// layer is therefore ecosystem-agnostic: callers pass the OSV ecosystem string.

export interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
}
export interface OsvRange {
  type: string; // "SEMVER" | "ECOSYSTEM" | "GIT"
  events: OsvEvent[];
}
export interface OsvAffected {
  package?: { ecosystem?: string; name?: string };
  ranges?: OsvRange[];
  versions?: string[];
  database_specific?: { severity?: string };
}
export interface OsvVuln {
  id: string;
  aliases?: string[];
  summary?: string;
  severity?: { type?: string; score?: string }[];
  affected?: OsvAffected[];
  database_specific?: { severity?: string };
}
interface OsvQueryResponse {
  vulns?: OsvVuln[];
}

const OSV_QUERY_URL = "https://api.osv.dev/v1/query";

function normalizeSeverity(s: string | undefined): Severity {
  switch ((s ?? "").toUpperCase()) {
    case "LOW":
      return "low";
    case "MODERATE":
    case "MEDIUM":
      return "moderate";
    case "HIGH":
      return "high";
    case "CRITICAL":
      return "critical";
    default:
      return "unknown";
  }
}

/** Fold OSV SEMVER events into a semver range string usable by node-semver. */
export function eventsToRange(events: OsvEvent[]): string | null {
  const parts: string[] = [];
  let openIntroduced: string | null = null;

  for (const ev of events) {
    if (ev.introduced !== undefined) {
      openIntroduced = ev.introduced === "0" ? "0.0.0" : ev.introduced;
    } else if (ev.fixed !== undefined && openIntroduced !== null) {
      parts.push(`>=${openIntroduced} <${ev.fixed}`);
      openIntroduced = null;
    } else if (ev.last_affected !== undefined && openIntroduced !== null) {
      parts.push(`>=${openIntroduced} <=${ev.last_affected}`);
      openIntroduced = null;
    }
  }
  // Unterminated interval => affected through the latest version.
  if (openIntroduced !== null) parts.push(`>=${openIntroduced}`);

  return parts.length ? parts.join(" || ") : null;
}

function affectedToVulnRange(vuln: OsvVuln, aff: OsvAffected): VulnRange | null {
  const severity = normalizeSeverity(aff.database_specific?.severity ?? vuln.database_specific?.severity);
  const aliases = [vuln.id, ...(vuln.aliases ?? [])];
  const base = { severity, id: vuln.id, aliases, source: "osv" as const, summary: vuln.summary };

  // Prefer explicit version lists when present (most precise).
  if (aff.versions && aff.versions.length) {
    return { ...base, kind: "versions", versions: new Set(aff.versions) };
  }

  const semverRange = aff.ranges?.find((r) => r.type === "SEMVER" || r.type === "ECOSYSTEM");
  if (semverRange) {
    const range = eventsToRange(semverRange.events ?? []);
    if (range) return { ...base, kind: "range", range };
  }
  return null;
}

/** Pure: convert an OSV query's vulns into normalized VulnRanges (no network). */
export function osvToVulnRanges(vulns: OsvVuln[], name: string): VulnRange[] {
  const out: VulnRange[] = [];
  for (const vuln of vulns) {
    for (const aff of vuln.affected ?? []) {
      // Some entries omit package name; OSV already scoped the query, so trust it.
      if (aff.package?.name && aff.package.name !== name) continue;
      const vr = affectedToVulnRange(vuln, aff);
      if (vr) out.push(vr);
    }
  }
  return out;
}

/** Query OSV for all vulnerabilities affecting a package (cached per process). */
export async function osvVulnRanges(osvEcosystem: string, name: string): Promise<VulnRange[]> {
  const key = `osv:${osvEcosystem}:${name}`;
  return memo(key, TTL.VULNS, async () => {
    const data = await fetchJSON<OsvQueryResponse>(OSV_QUERY_URL, {
      source: "OSV",
      method: "POST",
      body: { package: { ecosystem: osvEcosystem, name } },
    });
    if (!data?.vulns?.length) return [];
    return osvToVulnRanges(data.vulns, name);
  });
}
