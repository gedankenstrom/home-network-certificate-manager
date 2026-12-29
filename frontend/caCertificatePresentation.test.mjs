import test from "node:test";
import assert from "node:assert/strict";
import { displayDate, fingerprintGroups, publicCertificatePem, statusPresentation } from "./src/caCertificatePresentation.ts";

test("only a single public certificate can be downloaded", () => {
  const cert = "-----BEGIN CERTIFICATE-----\nYWJjZA==\n-----END CERTIFICATE-----\n";
  const key = "-----BEGIN PRIVATE KEY-----\nYWJjZA==\n-----END PRIVATE KEY-----\n";
  assert.equal(publicCertificatePem(cert), true);
  assert.equal(publicCertificatePem(key), false);
  assert.equal(publicCertificatePem(cert + key), false);
  assert.equal(publicCertificatePem(cert + cert), false);
});

test("both cards use the same status and date presentation", () => {
  assert.deepEqual(statusPresentation("valid"), { label: "Gültig", tone: "ok" });
  assert.equal(statusPresentation("expired").tone, "error");
  assert.equal(statusPresentation("not_yet_valid").tone, "warning");
  assert.equal(statusPresentation(undefined).label, "Unbekannt");
  assert.equal(displayDate("invalid"), "Unbekannt");
});

test("fingerprints are grouped without losing bytes", () => {
  const hex = "0123456789abcdef".repeat(4);
  const groups = fingerprintGroups(hex);
  assert.equal(groups.length, 8);
  assert.equal(groups.join("").replaceAll(":", ""), hex.toUpperCase());
  assert.deepEqual(fingerprintGroups("invalid"), []);
  assert.deepEqual(fingerprintGroups(undefined), []);
});
