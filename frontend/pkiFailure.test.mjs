import test from "node:test";
import assert from "node:assert/strict";
import { renewalFailureHint } from "./src/pkiFailure.ts";

test("renewal failures give actionable hints", () => {
  assert.match(renewalFailureHint("acme_tls"), /CA-Kette/);
  assert.match(renewalFailureHint("acme_dns"), /DNS/);
  assert.match(renewalFailureHint("acme_deployment"), /Nginx Proxy Manager/);
});

test("unknown and untrusted codes never appear in the interface", () => {
  assert.match(renewalFailureHint(), /nicht erfasst/);
  assert.doesNotMatch(renewalFailureHint("secret-value"), /secret-value/);
});
