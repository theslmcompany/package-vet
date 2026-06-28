import { test } from "node:test";
import assert from "node:assert/strict";
import { combineVerdict, maxSeverity, worstVerdict } from "../src/policy.js";

test("maxSeverity returns the higher severity", () => {
  assert.equal(maxSeverity("low", "high"), "high");
  assert.equal(maxSeverity("moderate", "unknown"), "moderate");
  assert.equal(maxSeverity("critical", "high"), "critical");
});

test("worstVerdict escalates correctly", () => {
  assert.equal(worstVerdict("warn", "block"), "block");
  assert.equal(worstVerdict("allow", "warn"), "warn");
  assert.equal(worstVerdict("allow", "allow"), "allow");
});

test("combineVerdict with no findings allows", () => {
  const { verdict, reasons } = combineVerdict([]);
  assert.equal(verdict, "allow");
  assert.deepEqual(reasons, ["Passed all checks."]);
});

test("combineVerdict picks the worst and labels reasons", () => {
  const { verdict, reasons } = combineVerdict([
    { verdict: "warn", reason: "a" },
    { verdict: "block", reason: "b" },
  ]);
  assert.equal(verdict, "block");
  assert.deepEqual(reasons, ["Warning: a", "Blocked: b"]);
});
