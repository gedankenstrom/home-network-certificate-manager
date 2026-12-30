import test from "node:test";
import assert from "node:assert/strict";
import { backupRequest, recoverBackup, rememberDownload, pendingBackup, finishBackup } from "./src/backupJob.ts";

const recipient = "age1" + "a".repeat(58);
test.beforeEach(() => {
  const values = new Map();
  globalThis.localStorage = {
    getItem: key => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
    removeItem: key => values.delete(key),
  };
});
test.afterEach(() => { delete globalThis.localStorage; });

test("stale browser requests never hide a failed service recovery", async () => {
  for (const flow of ["setup", "baseline"]) {
    backupRequest(flow, recipient);
    const failed = { phase: "failed", services_restored: false, request_id: "1".repeat(32) };
    assert.deepEqual((await recoverBackup(flow, failed)).job, failed);
  }
});

test("download progress belongs to exactly one backup request", async () => {
  const first = backupRequest("baseline", recipient);
  await recoverBackup("baseline", { phase: "ready", request_id: first.id });
  const sha = "d".repeat(64);
  rememberDownload(first.id, sha);
  assert.equal(pendingBackup("baseline").downloadedFor, sha);
  const second = backupRequest("baseline", recipient);
  assert.notEqual(first.id, second.id);
  rememberDownload(first.id, sha);
  finishBackup("baseline", first.id);
  assert.deepEqual(pendingBackup("baseline"), second);
  finishBackup("baseline", second.id);
  assert.equal(pendingBackup("baseline"), null);
});

test("unconfirmed backup requires explicit retry with same request ID", async () => {
  const first = backupRequest("setup", recipient);
  const result = await recoverBackup("setup", { phase: "idle" });
  assert.equal(result.rejected, true);
  assert.equal(backupRequest("setup", recipient, result.job).id, first.id);
});
