import { POLICY } from "./policy.js";
import type { TyposquatSignal } from "./types.js";

/**
 * Optimal String Alignment (restricted Damerau-Levenshtein) distance, with an
 * early exit once every cell in a row exceeds `max` (returns max+1). Inline /
 * dependency-free on purpose: a supply-chain-safety tool shouldn't pull a dep
 * just to measure string distance.
 */
export function damerauLevenshtein(a: string, b: string, max = 3): number {
  const al = a.length;
  const bl = b.length;
  if (Math.abs(al - bl) > max) return max + 1;
  if (al === 0) return bl;
  if (bl === 0) return al;

  let prevPrev: number[] = [];
  let prev: number[] = Array.from({ length: bl + 1 }, (_, j) => j);

  for (let i = 1; i <= al; i++) {
    const curr: number[] = new Array(bl + 1);
    curr[0] = i;
    let rowMin = curr[0];
    for (let j = 1; j <= bl; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, prevPrev[j - 2] + 1);
      }
      curr[j] = val;
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > max) return max + 1;
    prevPrev = prev;
    prev = curr;
  }
  return prev[bl];
}

function bareName(name: string): string {
  // "@scope/name" -> "name"; unscoped returned as-is.
  const slash = name.indexOf("/");
  return name.startsWith("@") && slash >= 0 ? name.slice(slash + 1) : name;
}

function fmt(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(0)}k`;
  return String(n);
}

export interface PopularData {
  set: Set<string>;
  weekly: Map<string, number>;
}

/**
 * Offline typosquat screen against the bundled popular list. `subjectWeekly` (the
 * subject package's own downloads, if known) sharpens the popularity-asymmetry
 * guard so we only flag the obscure impersonator, not the popular original.
 */
export function checkTyposquat(
  name: string,
  popular: PopularData,
  subjectWeekly: number | null = null
): TyposquatSignal {
  const none: TyposquatSignal = { suspicious: false, level: "none", reasons: [] };

  if (name.length < POLICY.TYPOSQUAT_MIN_LENGTH) return none;
  // Exact match: this IS the popular package, not an impersonation.
  if (popular.set.has(name)) return none;

  const subjectScoped = name.startsWith("@");
  const bare = bareName(name);
  if (bare.length < POLICY.TYPOSQUAT_MIN_LENGTH) return none;

  let nearestName: string | null = null;
  let nearestDist = Infinity;
  for (const cand of popular.set) {
    // Don't compare across the scoped/unscoped boundary (avoids @types/node vs node noise).
    if (cand.startsWith("@") !== subjectScoped) continue;
    const candBare = bareName(cand);
    if (Math.abs(candBare.length - bare.length) > POLICY.TYPOSQUAT_WARN_DISTANCE) continue;
    const dist = damerauLevenshtein(bare, candBare, POLICY.TYPOSQUAT_WARN_DISTANCE);
    if (dist < nearestDist) {
      nearestDist = dist;
      nearestName = cand;
      if (dist === 1) break; // can't do better while staying suspicious; stop early
    }
  }

  if (nearestName == null || nearestDist > POLICY.TYPOSQUAT_WARN_DISTANCE) return none;

  const targetWeekly = popular.weekly.get(nearestName) ?? null;
  // Asymmetry: a squat impersonates something MORE popular. Subject not in the
  // popular set is the offline signal; when both download counts are known,
  // require the target to dwarf the subject.
  let asymmetric = !popular.set.has(name);
  if (subjectWeekly != null && targetWeekly != null) {
    asymmetric = targetWeekly >= subjectWeekly * POLICY.TYPOSQUAT_POPULARITY_RATIO;
  }

  let level: TyposquatSignal["level"] = "none";
  if (nearestDist <= POLICY.TYPOSQUAT_BLOCK_DISTANCE) {
    level = asymmetric ? "block" : "warn";
  } else if (nearestDist <= POLICY.TYPOSQUAT_WARN_DISTANCE) {
    level = asymmetric ? "warn" : "none";
  }

  if (level === "none") return none;

  const pop = targetWeekly != null ? ` (${fmt(targetWeekly)} weekly downloads)` : "";
  return {
    suspicious: true,
    level,
    nearest: { name: nearestName, distance: nearestDist, targetWeekly },
    reasons: [
      `'${name}' is ${nearestDist} edit${nearestDist === 1 ? "" : "s"} from '${nearestName}'${pop}; possible typosquat/slopsquat.`,
    ],
  };
}
