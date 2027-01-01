const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const licensePath = path.join(root, "dist", "licenses.txt");
const requiredPackages = ["balanced-match", "brace-expansion"];
let licenses = fs.readFileSync(licensePath, "utf8");

for (const packageName of requiredPackages) {
  const heading = new RegExp(`^${packageName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "m");
  if (heading.test(licenses)) continue;

  const packageDir = path.join(root, "node_modules", packageName);
  const metadata = JSON.parse(fs.readFileSync(path.join(packageDir, "package.json"), "utf8"));
  const licenseFile = ["LICENSE", "LICENSE.md", "LICENSE.txt"]
    .map((name) => path.join(packageDir, name))
    .find((candidate) => fs.existsSync(candidate));
  if (!licenseFile) throw new Error(`Missing license file for ${packageName}`);

  licenses += `\n\n${packageName}\n${metadata.license ?? "MIT"}\n${fs.readFileSync(licenseFile, "utf8").trim()}\n`;
}

fs.writeFileSync(licensePath, licenses);
