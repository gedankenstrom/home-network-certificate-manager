const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const filename = path.resolve(__dirname, "../src/OfflineCaGuide.tsx");
// Read the command definitions without loading the React component.
const source = fs.readFileSync(filename, "utf8");
const definitions = source.slice(source.indexOf("const rootCreate"), source.indexOf("export function OfflineCaGuide"))
  .replace("name: string", "name").replace("rootFile: string", "rootFile");
const { rootCreate, rootRenew, signCommand, macCopy } = new Function(definitions +
  "; return { rootCreate, rootRenew, signCommand, macCopy };")();
const result = spawnSync("python3", [path.resolve(__dirname, "../../tests/exercise_offline_guide.py")], {
  input: JSON.stringify({rootCreate, rootRenew, sign: signCommand("root.crt"),
    signRenew: signCommand("renewed-root.crt"), copy: macCopy("intermediate.csr")}),
  encoding: "utf8", stdio: ["pipe", "inherit", "inherit"]
});
process.exit(result.status ?? 1);
