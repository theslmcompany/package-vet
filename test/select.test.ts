import { test } from "node:test";
import assert from "node:assert/strict";
import { selectBestVersion } from "../src/select.js";
import { npmVops } from "../src/ecosystems/npm/provider.js";
import type { VersionInfo, VulnRange } from "../src/types.js";

const DAY = 86_400_000;
const now = Date.now();

function v(version: string, ageDays: number | null, opts: { deprecated?: boolean } = {}): VersionInfo {
  return {
    version,
    publishedAt: ageDays == null ? null : now - ageDays * DAY,
    deprecated: opts.deprecated ?? false,
    installScripts: {},
  };
}

function vr(range: string, severity: VulnRange["severity"], id = "V"): VulnRange {
  return { kind: "range", range, severity, id, aliases: [id], source: "osv" };
}

function run(versions: VersionInfo[], opts: { range?: string; vulnRanges?: VulnRange[]; latest?: string } = {}) {
  return selectBestVersion({
    versions,
    vulnRanges: opts.vulnRanges ?? [],
    range: opts.range ?? "*",
    distTags: { latest: opts.latest ?? versions[versions.length - 1]?.version ?? "" },
    vops: npmVops,
    now,
  });
}

test("picks the newest safe version when all are mature", () => {
  const r = run([v("1.0.0", 100), v("1.1.0", 50), v("1.2.0", 30)]);
  assert.equal(r.best, "1.2.0");
  assert.equal(r.recommendedSafe, "1.2.0");
});

test("drops prereleases", () => {
  const r = run([v("1.2.0", 30), v("2.0.0-beta.1", 40)]);
  assert.equal(r.recommendedSafe, "1.2.0");
  assert.equal(r.dropped.prerelease, 1);
});

test("uses prereleases only when the range targets them", () => {
  const r = run([v("2.0.0-beta.1", 40)], { range: ">=2.0.0-0 <3.0.0-0" });
  assert.equal(r.best, "2.0.0-beta.1");
});

test("skips deprecated versions", () => {
  const r = run([v("1.0.0", 100), v("1.1.0", 50), v("1.2.0", 30, { deprecated: true })]);
  assert.equal(r.recommendedSafe, "1.1.0");
  assert.equal(r.dropped.deprecated, 1);
});

test("excludes vulnerable versions and recommends an older safe one", () => {
  const r = run([v("1.0.0", 100), v("1.1.0", 50), v("1.2.0", 30)], {
    vulnRanges: [vr(">=1.2.0", "high")],
  });
  assert.equal(r.recommendedSafe, "1.1.0");
  assert.equal(r.hadVulnerableVersions, true);
});

test("respects the maturity floor (prefers an aged version over a fresh one)", () => {
  const r = run([v("1.0.0", 100), v("1.1.0", 2)]);
  assert.equal(r.best, "1.0.0");
  assert.equal(r.relaxedFloor, false);
});

test("relaxes the floor when every safe version is brand new", () => {
  const r = run([v("1.1.0", 2), v("1.2.0", 1)]);
  assert.equal(r.best, "1.2.0");
  assert.equal(r.relaxedFloor, true);
});

test("fallback: all in-range vulnerable -> lowest severity, no safe recommendation", () => {
  const r = run([v("1.0.0", 100), v("1.1.0", 50)], {
    vulnRanges: [vr("=1.0.0", "moderate", "A"), vr("=1.1.0", "high", "B")],
  });
  assert.equal(r.best, "1.0.0"); // moderate < high
  assert.equal(r.recommendedSafe, null);
  assert.equal(r.worstUnavoidableSeverity, "moderate");
});

test("fallback: only deprecated (non-vulnerable) versions", () => {
  const r = run([v("1.0.0", 100, { deprecated: true }), v("1.1.0", 50, { deprecated: true })]);
  assert.equal(r.best, "1.1.0");
  assert.equal(r.recommendedSafe, null);
  assert.equal(r.onlyDeprecated, true);
  assert.equal(r.recommendedDeprecated, true);
});

test("prefers a deprecated-but-clean version over a vulnerable one", () => {
  const r = run([v("1.0.0", 100, { deprecated: true }), v("1.1.0", 50)], {
    vulnRanges: [vr("=1.1.0", "critical")],
  });
  assert.equal(r.best, "1.0.0");
  assert.equal(r.onlyDeprecated, true);
});

test("no version matches the range", () => {
  const r = run([v("1.0.0", 100), v("1.2.0", 30)], { range: "^9" });
  assert.equal(r.best, null);
  assert.equal(r.inRangeCount, 0);
});
