import test from "node:test";
import assert from "node:assert/strict";
import { isExternalSummary } from "./src/externalSummary.ts";

const summary = { enabled: true, total: 4, active: 2, inactive: 2, serve: 2, funnel: 1, issues: 1 };
test("accepts actual counts including a disabled integration", () => {
  assert.equal(isExternalSummary(summary), true);
  assert.equal(isExternalSummary({ enabled: false, total: 0, active: 0, inactive: 0, serve: 0, funnel: 0, issues: 0 }), true);
});
test("rejects unavailable or inconsistent status instead of displaying invented counts", () => {
  for (const value of [null, {}, { error: "offline" }, { ...summary, active: 5 },
    { ...summary, serve: -1 }, { ...summary, issues: 5 }, { ...summary, total: "4" }])
    assert.equal(isExternalSummary(value), false);
});
