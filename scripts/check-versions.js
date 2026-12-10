// Fails if the README's tested-on table or the changelog has no entry for the package version.
import { readFileSync } from "node:fs";
const { version: v } = JSON.parse(readFileSync("package.json", "utf8"));
const problems = [];
if (!readFileSync("README.md", "utf8").includes(`| ${v} |`)) problems.push("README.md table");
if (!readFileSync("CHANGELOG.md", "utf8").includes(`## ${v} `)) problems.push("CHANGELOG.md");
if (problems.length) {
  console.error(`Version ${v} is missing from: ${problems.join(", ")}`);
  process.exit(1);
}
console.log(`Version ${v} is consistent.`);
