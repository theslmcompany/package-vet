import { test } from "node:test";
import assert from "node:assert/strict";
import { mergeVulnRanges, matchVuln } from "../src/vulns.js";
import { npmVops } from "../src/ecosystems/npm/provider.js";
import type { VulnRange } from "../src/types.js";

test("mergeVulnRanges collapses the same advisory across sources", () => {
  const osv: VulnRange[] = [
    { kind: "range", range: ">=1.0.0", severity: "moderate", id: "GHSA-1", aliases: ["GHSA-1", "CVE-1"], source: "osv" },
  ];
  const native: VulnRange[] = [
    { kind: "range", range: ">=1.0.0", severity: "high", id: "GHSA-1", aliases: ["GHSA-1"], source: "native" },
  ];
  const merged = mergeVulnRanges(osv, native);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].source, "both");
  assert.equal(merged[0].severity, "high"); // worst wins
  assert.ok(merged[0].aliases.includes("CVE-1"));
});

test("mergeVulnRanges keeps distinct advisories separate", () => {
  const osv: VulnRange[] = [
    { kind: "range", range: ">=1.0.0", severity: "low", id: "GHSA-1", aliases: ["GHSA-1"], source: "osv" },
  ];
  const native: VulnRange[] = [
    { kind: "range", range: ">=2.0.0", severity: "high", id: "GHSA-2", aliases: ["GHSA-2"], source: "native" },
  ];
  assert.equal(mergeVulnRanges(osv, native).length, 2);
});

test("matchVuln matches semver ranges", () => {
  const ranges: VulnRange[] = [{ kind: "range", range: ">=1.2.0", severity: "high", id: "V", aliases: ["V"], source: "osv" }];
  assert.ok(matchVuln("1.3.0", ranges, npmVops));
  assert.equal(matchVuln("1.1.0", ranges, npmVops), null);
});

test("matchVuln matches explicit version sets", () => {
  const ranges: VulnRange[] = [{ kind: "versions", versions: new Set(["1.0.0"]), severity: "low", id: "V", aliases: ["V"], source: "osv" }];
  assert.ok(matchVuln("1.0.0", ranges, npmVops));
  assert.equal(matchVuln("1.0.1", ranges, npmVops), null);
});

test("matchVuln includes prereleases so a vulnerable prerelease isn't deemed safe", () => {
  const ranges: VulnRange[] = [{ kind: "range", range: ">=1.0.0 <2.0.0", severity: "high", id: "V", aliases: ["V"], source: "osv" }];
  assert.ok(matchVuln("1.2.0-beta.1", ranges, npmVops));
});
