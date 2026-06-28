import { test } from "node:test";
import assert from "node:assert/strict";
import { eventsToRange, osvToVulnRanges, type OsvVuln } from "../src/osv.js";

test("eventsToRange folds introduced/fixed pairs", () => {
  assert.equal(eventsToRange([{ introduced: "0" }, { fixed: "1.2.3" }]), ">=0.0.0 <1.2.3");
  assert.equal(eventsToRange([{ introduced: "1.0.0" }, { fixed: "1.5.0" }]), ">=1.0.0 <1.5.0");
});

test("eventsToRange handles last_affected and open intervals", () => {
  assert.equal(eventsToRange([{ introduced: "1.0.0" }, { last_affected: "1.4.9" }]), ">=1.0.0 <=1.4.9");
  assert.equal(eventsToRange([{ introduced: "2.0.0" }]), ">=2.0.0");
});

test("eventsToRange joins multiple intervals", () => {
  const r = eventsToRange([
    { introduced: "0" },
    { fixed: "1.0.0" },
    { introduced: "2.0.0" },
    { fixed: "2.1.0" },
  ]);
  assert.equal(r, ">=0.0.0 <1.0.0 || >=2.0.0 <2.1.0");
});

test("eventsToRange returns null for empty events", () => {
  assert.equal(eventsToRange([]), null);
});

test("osvToVulnRanges prefers explicit version lists", () => {
  const vulns: OsvVuln[] = [
    {
      id: "GHSA-x",
      aliases: ["CVE-1"],
      affected: [{ package: { name: "pkg" }, versions: ["1.0.0", "1.0.1"], database_specific: { severity: "HIGH" } }],
    },
  ];
  const [r] = osvToVulnRanges(vulns, "pkg");
  assert.equal(r.kind, "versions");
  assert.equal(r.severity, "high");
  assert.ok(r.versions?.has("1.0.1"));
  assert.deepEqual(r.aliases, ["GHSA-x", "CVE-1"]);
});

test("osvToVulnRanges builds a range from SEMVER events", () => {
  const vulns: OsvVuln[] = [
    {
      id: "GHSA-y",
      affected: [{ package: { name: "pkg" }, ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.2.0" }] }] }],
    },
  ];
  const [r] = osvToVulnRanges(vulns, "pkg");
  assert.equal(r.kind, "range");
  assert.equal(r.range, ">=1.0.0 <1.2.0");
  assert.equal(r.severity, "unknown"); // no severity provided
});

test("osvToVulnRanges skips affected entries for other packages", () => {
  const vulns: OsvVuln[] = [
    { id: "GHSA-z", affected: [{ package: { name: "other" }, versions: ["1.0.0"] }] },
  ];
  assert.equal(osvToVulnRanges(vulns, "pkg").length, 0);
});
