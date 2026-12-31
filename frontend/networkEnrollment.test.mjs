import test from "node:test";
import assert from "node:assert/strict";
import { enrollmentAllowed } from "./src/networkEnrollment.ts";

const rules = [{ cidr: "10.77.0.66/32", ports: [18765], schemes: ["http"] }];
test("requires matching address, port and protocol", () => {
  assert.equal(enrollmentAllowed("10.77.0.66", 18765, "http", rules), true);
  assert.equal(enrollmentAllowed("10.77.0.111", 9301, "http", rules), false);
  assert.equal(enrollmentAllowed("10.77.0.66", 18765, "https", rules), false);
});
test("handles subnets and rejects malformed addresses", () => {
  const subnet = [{ cidr: "10.77.0.0/24", ports: [9301], schemes: ["http"] }];
  assert.equal(enrollmentAllowed("10.77.0.111", 9301, "http", subnet), true);
  assert.equal(enrollmentAllowed("192.168.26.111", 9301, "http", subnet), false);
  assert.equal(enrollmentAllowed("10.77.0.999", 9301, "http", subnet), false);
});
