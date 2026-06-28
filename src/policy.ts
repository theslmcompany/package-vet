import type { Severity, Verdict } from "./types.js";

/** Hardcoded, sensible defaults. No env/param config this iteration. */
export const POLICY = {
  /** A release must be at least this old to be "trusted-fresh" (preferred floor). */
  STRICT_FLOOR_DAYS: 21,
  /** Relaxed maturity floor if the strict floor empties the candidate set. */
  MATURITY_FLOOR_DAYS: 7,
  /** First-publish age below which the whole package is flagged (warn). */
  NEW_PACKAGE_WARN_DAYS: 30,
  /** Weekly downloads below which the package is flagged as obscure (warn). */
  MIN_WEEKLY_DOWNLOADS: 100,
  /** Edit distance to a far-more-popular package that triggers a block. */
  TYPOSQUAT_BLOCK_DISTANCE: 1,
  /** Edit distance that triggers a warn. */
  TYPOSQUAT_WARN_DISTANCE: 2,
  /** Live popularity asymmetry: target must be this many times more downloaded. */
  TYPOSQUAT_POPULARITY_RATIO: 10,
  /** Don't run typosquat on names shorter than this. */
  TYPOSQUAT_MIN_LENGTH: 3,
  /** Vuln severities that force a block when no safe version exists. */
  BLOCKING_SEVERITIES: new Set<Severity>(["high", "critical"]),
} as const;

const SEVERITY_RANK: Record<Severity, number> = {
  unknown: 1, // treat unknown conservatively (above "none")
  low: 1,
  moderate: 2,
  high: 3,
  critical: 4,
};

export function severityRank(s: Severity): number {
  return SEVERITY_RANK[s] ?? 1;
}

export function maxSeverity(a: Severity, b: Severity): Severity {
  return severityRank(a) >= severityRank(b) ? a : b;
}

const VERDICT_RANK: Record<Verdict, number> = { allow: 0, warn: 1, block: 2 };

export function worstVerdict(a: Verdict, b: Verdict): Verdict {
  return VERDICT_RANK[a] >= VERDICT_RANK[b] ? a : b;
}

export interface Finding {
  verdict: "warn" | "block";
  reason: string;
}

/** Combine findings into a single verdict (worst wins) plus human-readable reasons. */
export function combineVerdict(findings: Finding[]): { verdict: Verdict; reasons: string[] } {
  let verdict: Verdict = "allow";
  const reasons: string[] = [];
  for (const f of findings) {
    verdict = worstVerdict(verdict, f.verdict);
    reasons.push(`${f.verdict === "block" ? "Blocked" : "Warning"}: ${f.reason}`);
  }
  if (verdict === "allow") reasons.push("Passed all checks.");
  return { verdict, reasons };
}
