import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const projectRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const workerPath = resolve(projectRoot, "dist/server/index.js");
const manifestPath = resolve(projectRoot, "dist/.openai/hosting.json");

const [source, manifestRaw] = await Promise.all([
  readFile(workerPath, "utf8"),
  readFile(manifestPath, "utf8"),
]);
const manifest = JSON.parse(manifestRaw);
assert.equal(typeof manifest.project_id, "string", "hosting.json must declare project_id");
assert.ok(manifest.project_id.length > 0, "hosting.json project_id must be non-empty");
assert.equal(manifest.r2, "BUCKET", "hosting.json must declare R2 binding BUCKET");
assert.equal(source.includes("innerHTML"), false, "worker bundle must not contain innerHTML sinks");

// A data URL forces ESM parsing even though the generated output has no package.json.
const moduleUrl = `data:text/javascript;base64,${Buffer.from(source).toString("base64")}`;
const workerModule = await import(moduleUrl);
assert.equal(
  typeof workerModule.default?.fetch,
  "function",
  `${pathToFileURL(workerPath)} must export default.fetch`,
);

console.log("Artifact is valid ESM, passes static checks, and exports default.fetch");
