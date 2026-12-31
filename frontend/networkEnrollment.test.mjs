import test from "node:test";
import assert from "node:assert/strict";
import { certificateNameOptions, enrollmentAllowed } from "./src/networkEnrollment.ts";

test("certificate suggestions contain unique valid names, never IPs or wildcards", () => {
  const certificates = ["NAS.home.arpa", "nas.home.arpa", "*.home.arpa", "192.168.1.1", "bad name", "broken.home.arpa"]
    .map(domain => ({ domain, status: domain.startsWith("broken") ? "error" : "valid" }));
  assert.deepEqual(certificateNameOptions(certificates), ["nas.home.arpa"]);
});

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
test("private mode permits only valid private IPv4 HTTP targets and ports", () => {
  for (const address of ["10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.25.111"]) {
    assert.equal(enrollmentAllowed(address, 9301, "http", [], true), true);
  }
  for (const address of ["172.15.0.1", "172.32.0.1", "127.0.0.1", "169.254.169.254", "8.8.8.8", "::1", "192.168.025.1"]) {
    assert.equal(enrollmentAllowed(address, 9301, "http", [], true), false);
  }
  for (const port of [0, 65536, 1.5]) assert.equal(enrollmentAllowed("10.0.0.1", port, "http", [], true), false);
  assert.equal(enrollmentAllowed("10.0.0.1", 80, "tcp", [], true), false);
  assert.equal(enrollmentAllowed("10.0.0.1", 80, "https", [], false), false);
});
