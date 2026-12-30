const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");

// Compile a temporary CommonJS copy using the project's TypeScript compiler.
const temp = fs.mkdtempSync(path.join(__dirname, ".ca-test-"));
process.on("exit", () => fs.rmSync(temp, { recursive: true, force: true }));
fs.cpSync(path.join(__dirname, "src"), path.join(temp, "src"), { recursive: true });
fs.writeFileSync(path.join(temp, "package.json"), '{"type":"commonjs"}');
execFileSync(process.execPath, [path.join(path.dirname(require.resolve("typescript/package.json")), "bin/tsc"), "--ignoreConfig",
  "--module", "node16", "--moduleResolution", "node16", "--jsx", "react-jsx",
  "--target", "es2022", "--esModuleInterop", "--skipLibCheck", "--outDir", path.join(temp, "out"),
  path.join(temp, "src/CaRenewalWizard.tsx"), path.join(temp, "src/CaCertificateCard.tsx")]);
const { CaCertificateCard } = require(path.join(temp, "out/CaCertificateCard.js"));
const { CaRenewalWizard } = require(path.join(temp, "out/CaRenewalWizard.js"));
const render = (component, props) => renderToStaticMarkup(React.createElement(component, props));
const certificate = { status: "valid", days_remaining: 30, not_before: "2026-01-01T12:00:00Z",
  not_after: "2027-01-01T12:00:00Z", fingerprint: "AB".repeat(32) };

test("CA cards have independent accessible details and public download actions", () => {
  for (const role of ["root", "intermediate"]) {
    const html = render(CaCertificateCard, { role, certificate, detailsOpen: false, onToggleDetails() {} });
    assert.match(html, /Gültig/);
    assert.match(html, /Zertifikat herunterladen/);
    assert.ok(html.includes('aria-controls="ca-' + role + '-details"'));
    assert.ok(html.includes('id="ca-' + role + '-details"'));
    assert.match(html, /hidden=""/);
    assert.match(html, /Fingerabdruck kopieren/);
    const open = render(CaCertificateCard, { role, certificate, detailsOpen: true, onToggleDetails() {} });
    assert.match(open, /aria-expanded="true"/);
    assert.doesNotMatch(open, /hidden=""/);
  }
});
test("missing CA data disables downloads", () => {
  const html = render(CaCertificateCard, { role: "root", detailsOpen: false, onToggleDetails() {} });
  assert.match(html, /disabled=""/);
  assert.match(html, /Unbekannt/);
});
test("separate renewal explains unchanged root", () => {
  const html = render(CaRenewalWizard, { mode: "intermediate", current: null, counts: null, onClose() {} });
  assert.match(html, /Root bleibt erhalten/);
  assert.match(html, /Schritt 1 von 13/);
  assert.match(html, /Voraussetzungen prüfen/);
});
test("full renewal and read-only check have distinct introductions", () => {
  const props = { current: null, counts: null, onClose() {} };
  const full = render(CaRenewalWizard, { ...props, mode: "full" });
  assert.match(full, /CA-Zertifikate vorbereiten/);
  const check = render(CaRenewalWizard, { ...props, mode: "check" });
  assert.match(check, /Es werden keine Zertifikate geändert/);
  assert.doesNotMatch(check, /ca-source/);
});
