import test from "node:test";
import assert from "node:assert/strict";
import { isHttpsReady, waitForHttps } from "./src/httpsReadiness.ts";

test("requires a verified connection and a non-server-error response", () => {
  assert.equal(isHttpsReady({ reachable: false }), false);
  assert.equal(isHttpsReady({ reachable: true, http_status: 503 }), false);
  assert.equal(isHttpsReady({ reachable: true, http_status: 401 }), true);
  assert.equal(isHttpsReady({ reachable: true, http_status: 200 }), true);
});
test("retries connection failures and stops as soon as HTTPS responds", async () => {
  let time = 0, calls = 0;
  const states = [];
  await waitForHttps(async () => {
    if (++calls === 1) throw Error("offline");
    return { reachable: true, http_status: 200 };
  }, s => states.push(s), new AbortController().signal, {
    now: () => time, sleep: async ms => { time += ms; },
  });
  assert.equal(calls, 2);
  assert.equal(states.at(-1).phase, "ready");
  assert.equal(states.at(-1).elapsed, 5000);
});
test("reports timeout and never reports success after cancellation", async () => {
  let time = 0;
  const states = [];
  await waitForHttps(async () => ({ reachable: false }), s => states.push(s),
    new AbortController().signal, { limit: 12000, now: () => time, sleep: async ms => { time += ms; } });
  assert.equal(states.at(-1).phase, "timeout");
  const controller = new AbortController();
  const cancelled = [];
  await waitForHttps(async () => { controller.abort(); return { reachable: true, http_status: 200 }; },
    s => cancelled.push(s), controller.signal);
  assert.equal(cancelled.some(s => s.phase === "ready"), false);
});

test("keeps the last DNS failure when the check times out", async () => {
  let time = 0;
  const states = [];
  await waitForHttps(async () => ({ reachable: false, reason: "dns" }),
    s => states.push(s), new AbortController().signal,
    { limit: 5000, now: () => time, sleep: async ms => { time += ms; } });
  assert.equal(states.at(-1).phase, "timeout");
  assert.equal(states.at(-1).result.reason, "dns");
});
