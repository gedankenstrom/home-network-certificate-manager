// Exercise the commands rendered by the current guide, including its workspace checks.
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");
const frontend = path.resolve(__dirname, "..");
const temp = fs.mkdtempSync(path.join(frontend, ".guide-test-"));
try {
  fs.writeFileSync(path.join(temp, "package.json"), '{"type":"commonjs"}');
  fs.cpSync(path.join(frontend, "src"), path.join(temp, "src"), { recursive: true });
  execFileSync(process.execPath, [path.join(path.dirname(require.resolve("typescript/package.json")), "bin/tsc"),
    "--ignoreConfig", "--module", "node16", "--moduleResolution", "node16", "--jsx", "react-jsx",
    "--target", "es2022", "--skipLibCheck", "--outDir", path.join(temp, "out"),
    path.join(temp, "src/OfflineCaGuide.tsx")]);
  const { OfflineCaGuide } = require(path.join(temp, "out/OfflineCaGuide.js"));
  function command(selectedPurpose, step, needle) {
    const html = renderToStaticMarkup(React.createElement(OfflineCaGuide, {
      os: "macOS", operation: "test", selectedPurpose, step, csr: "synthetic", available: true
    }));
    const blocks = Array.from(html.matchAll(/<pre[^>]*>([\s\S]*?)<\/pre>/g), m => m[1])
      .filter(s => s.includes(needle));
    if (blocks.length !== 1) throw Error("Expected one command for " + needle);
    return blocks[0].replaceAll("&quot;", '"').replaceAll("&#x27;", "'")
      .replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&");
  }
  const commands = {rootCreate: command("rotate", 2, "guide create-root"),
    rootRenew: command("renew", 2, "guide renew-root"), copy: command("rotate", 3, "osascript"),
    sign: command("rotate", 4, "guide intermediate"), signRenew: command("renew", 4, "guide intermediate")};
  execFileSync("python3", [path.resolve(frontend, "../tests/exercise_offline_guide.py")],
    { input: JSON.stringify(commands), stdio: ["pipe", "inherit", "inherit"] });
} finally {
  fs.rmSync(temp, { recursive: true, force: true });
}
