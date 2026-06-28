import { POLICY, severityRank } from "./policy.js";
import { matchVuln } from "./vulns.js";
import type { Severity, VersionInfo, VersionOps, VulnRange } from "./types.js";

const DAY_MS = 86_400_000;

export interface SelectResult {
  /** Chosen version. In the all-vulnerable fallback this is returned for transparency. */
  best: string | null;
  /** Equals `best` only when it is actually safe (clean + not deprecated). */
  recommendedSafe: string | null;
  latest: string | null;
  inRangeCount: number;
  dropped: { invalid: number; prerelease: number; vulnerable: number; deprecated: number };
  relaxedFloor: boolean;
  hadVulnerableVersions: boolean;
  onlyDeprecated: boolean;
  recommendedDeprecated: boolean;
  /** Severity carried by `best` when no safe version exists (drives a block). */
  worstUnavoidableSeverity: Severity | null;
  degraded: string[];
}

interface Candidate {
  info: VersionInfo;
  vuln: VulnRange | null;
  worstSeverity: Severity; // worst severity among all vulns hitting this version
  ageDays: number | null;
}

function worstSeverityFor(version: string, ranges: VulnRange[], vops: VersionOps): Severity {
  let worst: Severity = "unknown";
  let found = false;
  for (const r of ranges) {
    const hit = r.kind === "versions" ? r.versions?.has(version) : r.range && vops.satisfies(version, r.range, { includePrerelease: true });
    if (hit) {
      found = true;
      if (severityRank(r.severity) >= severityRank(worst)) worst = r.severity;
    }
  }
  return found ? worst : "unknown";
}

function newest(list: Candidate[], vops: VersionOps): Candidate {
  return [...list].sort((a, b) => vops.rcompare(a.info.version, b.info.version))[0];
}

/**
 * Pure best-version selector. Picks the newest version that satisfies `range`,
 * is not a prerelease, not deprecated, not vulnerable, and old enough to have
 * been vetted by the community. Falls back transparently when nothing safe
 * exists — but never silently recommends a vulnerable version as safe.
 */
export function selectBestVersion(args: {
  versions: VersionInfo[];
  vulnRanges: VulnRange[];
  range: string;
  distTags: Record<string, string>;
  vops: VersionOps;
  now?: number;
}): SelectResult {
  const { versions, vulnRanges, range, distTags, vops } = args;
  const now = args.now ?? Date.now();
  const latest = distTags.latest ?? null;

  const result: SelectResult = {
    best: null,
    recommendedSafe: null,
    latest,
    inRangeCount: 0,
    dropped: { invalid: 0, prerelease: 0, vulnerable: 0, deprecated: 0 },
    relaxedFloor: false,
    hadVulnerableVersions: false,
    onlyDeprecated: false,
    recommendedDeprecated: false,
    worstUnavoidableSeverity: null,
    degraded: [],
  };

  // 1. valid versions
  const valid = versions.filter((v) => {
    if (vops.isValid(v.version)) return true;
    result.dropped.invalid++;
    return false;
  });

  // 2. satisfying range (include prereleases here; drop them in next step)
  const satisfying = valid.filter((v) => vops.satisfies(v.version, range, { includePrerelease: true }));
  result.inRangeCount = satisfying.length;
  if (satisfying.length === 0) {
    result.degraded.push("No published version satisfies the requested range.");
    return result;
  }

  // 3. drop prereleases unless the range only resolves to prereleases
  let candidatesInfo = satisfying.filter((v) => !vops.isPrerelease(v.version));
  result.dropped.prerelease = satisfying.length - candidatesInfo.length;
  if (candidatesInfo.length === 0) {
    candidatesInfo = satisfying; // range explicitly targets a prerelease channel
    result.degraded.push("Only prerelease versions match the range.");
  }

  // 4. annotate with vuln + age
  const candidates: Candidate[] = candidatesInfo.map((info) => {
    const vuln = matchVuln(info.version, vulnRanges, vops);
    return {
      info,
      vuln,
      worstSeverity: vuln ? worstSeverityFor(info.version, vulnRanges, vops) : "unknown",
      ageDays: info.publishedAt == null ? null : (now - info.publishedAt) / DAY_MS,
    };
  });
  result.dropped.vulnerable = candidates.filter((c) => c.vuln).length;
  result.dropped.deprecated = candidates.filter((c) => c.info.deprecated).length;
  result.hadVulnerableVersions = result.dropped.vulnerable > 0;

  // 5. safe = not deprecated, not vulnerable
  const safe = candidates.filter((c) => !c.info.deprecated && !c.vuln);

  if (safe.length > 0) {
    // 6. maturity floor (null age treated as old enough)
    const aged = (floor: number) => safe.filter((c) => c.ageDays == null || c.ageDays >= floor);
    let pool = aged(POLICY.STRICT_FLOOR_DAYS);
    if (pool.length === 0) {
      pool = aged(POLICY.MATURITY_FLOOR_DAYS);
      result.relaxedFloor = true;
    }
    if (pool.length === 0) {
      pool = safe; // last resort: everything safe is brand-new
      result.relaxedFloor = true;
      result.degraded.push("All safe versions are below the maturity floor (very recently published).");
    }
    const pick = newest(pool, vops);
    result.best = pick.info.version;
    result.recommendedSafe = pick.info.version;
    return result;
  }

  // 7. no safe version — fallback ladder
  const cleanButDeprecated = candidates.filter((c) => c.info.deprecated && !c.vuln);
  const vulnerable = candidates.filter((c) => c.vuln);

  if (cleanButDeprecated.length > 0) {
    const pick = newest(cleanButDeprecated, vops);
    result.best = pick.info.version;
    result.onlyDeprecated = true;
    result.recommendedDeprecated = true;
    result.degraded.push("Only deprecated (but non-vulnerable) versions are available.");
    return result;
  }

  if (vulnerable.length > 0) {
    // Lowest severity first, then newest. Returned for transparency, not as safe.
    const pick = [...vulnerable].sort((a, b) => {
      const d = severityRank(a.worstSeverity) - severityRank(b.worstSeverity);
      return d !== 0 ? d : vops.rcompare(a.info.version, b.info.version);
    })[0];
    result.best = pick.info.version;
    result.worstUnavoidableSeverity = pick.worstSeverity;
    result.recommendedDeprecated = pick.info.deprecated;
    result.degraded.push("Every in-range version has a known vulnerability.");
    return result;
  }

  return result;
}
