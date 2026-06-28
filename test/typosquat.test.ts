import { test } from "node:test";
import assert from "node:assert/strict";
import { damerauLevenshtein, checkTyposquat, type PopularData } from "../src/typosquat.js";

function popular(entries: [string, number?][]): PopularData {
  const set = new Set<string>();
  const weekly = new Map<string, number>();
  for (const [name, w] of entries) {
    set.add(name);
    if (w != null) weekly.set(name, w);
  }
  return { set, weekly };
}

test("damerauLevenshtein basic edits", () => {
  assert.equal(damerauLevenshtein("abc", "abc"), 0);
  assert.equal(damerauLevenshtein("abc", "abd"), 1); // substitution
  assert.equal(damerauLevenshtein("abc", "ab"), 1); // deletion
  assert.equal(damerauLevenshtein("abc", "abcd"), 1); // insertion
  assert.equal(damerauLevenshtein("request", "reqeust"), 1); // transposition
  assert.equal(damerauLevenshtein("lodash", "loadsh"), 1); // transposition
});

test("damerauLevenshtein early-exits beyond max", () => {
  assert.equal(damerauLevenshtein("abcdef", "uvwxyz", 3), 4); // returns max+1
});

test("exact match is never flagged", () => {
  const r = checkTyposquat("lodash", popular([["lodash", 52_000_000]]));
  assert.equal(r.level, "none");
});

test("distance-1 to a far-more-popular package blocks", () => {
  const r = checkTyposquat("loadsh", popular([["lodash", 52_000_000]]));
  assert.equal(r.level, "block");
  assert.equal(r.nearest?.name, "lodash");
  assert.equal(r.nearest?.distance, 1);
});

test("distance-2 warns", () => {
  const r = checkTyposquat("raict", popular([["react", 25_000_000]]));
  assert.equal(r.level, "warn");
  assert.equal(r.nearest?.distance, 2);
});

test("names shorter than the minimum are skipped", () => {
  const r = checkTyposquat("ex", popular([["express", 35_000_000]]));
  assert.equal(r.level, "none");
});

test("does not compare across the scoped/unscoped boundary", () => {
  const r = checkTyposquat("@x/loadsh", popular([["lodash", 52_000_000]]));
  assert.equal(r.level, "none");
});

test("popularity asymmetry downgrades when subject is itself popular", () => {
  // target 52M is NOT >= subject 600M * 10, so not asymmetric -> warn, not block.
  const r = checkTyposquat("loadsh", popular([["lodash", 52_000_000]]), 600_000_000);
  assert.equal(r.level, "warn");
});
