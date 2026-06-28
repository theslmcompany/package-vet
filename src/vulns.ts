import { maxSeverity } from "./policy.js";
import type { VersionOps, VulnRange } from "./types.js";

function idSet(v: VulnRange): Set<string> {
  return new Set([v.id, ...v.aliases].map((s) => s.toLowerCase()));
}

function shareAlias(a: VulnRange, b: VulnRange): boolean {
  const ids = idSet(a);
  for (const id of idSet(b)) if (ids.has(id)) return true;
  return false;
}

/**
 * Merge OSV and native (npm audit) advisories. Cross-checks via id/alias overlap:
 * the same vuln from both sources collapses into one entry marked source "both",
 * with the higher severity and the union of aliases. Worst-severity wins on
 * conflict; verdict is unaffected either way, but reasons stay clean.
 */
export function mergeVulnRanges(osv: VulnRange[], native: VulnRange[]): VulnRange[] {
  const merged: VulnRange[] = osv.map((v) => ({ ...v, aliases: [...v.aliases] }));

  for (const n of native) {
    const existing = merged.find((e) => shareAlias(e, n));
    if (existing) {
      existing.source = "both";
      existing.severity = maxSeverity(existing.severity, n.severity);
      existing.aliases = Array.from(new Set([...existing.aliases, ...n.aliases, n.id]));
      existing.summary = existing.summary ?? n.summary;
    } else {
      merged.push({ ...n, aliases: [...n.aliases] });
    }
  }
  return merged;
}

/** Does a concrete version fall within any vuln range? Returns the match or null. */
export function matchVuln(version: string, ranges: VulnRange[], vops: VersionOps): VulnRange | null {
  for (const r of ranges) {
    if (r.kind === "versions") {
      if (r.versions?.has(version)) return r;
    } else if (r.range) {
      // includePrerelease so a vulnerable prerelease isn't treated as safe.
      if (vops.satisfies(version, r.range, { includePrerelease: true })) return r;
    }
  }
  return null;
}
