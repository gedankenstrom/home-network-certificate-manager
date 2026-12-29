import test from "node:test";
import assert from "node:assert/strict";
import { overviewHealth, trustHealthy } from "./src/healthPresentation.ts";
const counts = { total: 3, valid: 3, warning: 0, critical: 0, expired: 0, errors: 0 };
const ca = { status: "ok", health: { reachable: true }, acme: { reachable: true } };
const lifecycle = { status: "ok", chain_valid: true, root: { status: "valid" }, intermediate: { status: "valid" } };
test("healthy overview requires complete data", () => {
  assert.deepEqual(overviewHealth(counts, ca, { status: "ok" }, false),
    { attention: 0, caIssue: false, unknown: false, problem: false });
  assert.equal(overviewHealth(counts, ca, null, false).unknown, true);
  assert.equal(overviewHealth(counts, ca, { status: "ok" }, true).unknown, true);
});
test("expired certificates and unavailable services demand attention", () => {
  assert.equal(overviewHealth({ ...counts, expired: 1 }, ca, { status: "ok" }, false).problem, true);
  assert.equal(overviewHealth(counts, { ...ca, acme: { reachable: false } }, { status: "ok" }, false).caIssue, true);
  assert.equal(overviewHealth(counts, ca, { status: "warning" }, false).problem, true);
});
test("chain warnings and missing data never appear healthy", () => {
  assert.equal(trustHealthy(lifecycle, ca, false), true);
  assert.equal(trustHealthy({ ...lifecycle, status: "warning" }, ca, false), false);
  assert.equal(trustHealthy({ ...lifecycle, chain_valid: false }, ca, false), false);
  assert.equal(trustHealthy(lifecycle, null, false), false);
  assert.equal(trustHealthy(lifecycle, ca, true), false);
});
