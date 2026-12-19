// Config schema contract test for the built Host bundle. Runs after `pnpm build`
// in CI; verifies the exported Schemastery schema validates the row config and
// keeps every supported override optional and volatile.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Config, apply, inject } from "../lib/index.js";

assert.deepEqual(inject, ["tools"]);
assert.equal(typeof apply, "function");

const keys = ["brokerDir", "brokerConfig", "stateDir", "python", "port", "database"];
const empty = Config({});
for (const key of keys) {
  assert.equal(typeof empty[key]?.get, "function", `${key} is a volatile field`);
  assert.equal(empty[key].get(), undefined, `${key} is optional`);
}

const configured = Config({
  port: 18999,
  stateDir: "D:/state",
  brokerConfig: "D:/state/config.json",
  brokerDir: "D:/legacy-broker",
  python: "/opt/python3",
  database: "D:/vault.kdbx",
});
assert.equal(configured.port.get(), 18999);
assert.equal(configured.stateDir.get(), "D:/state");
assert.equal(configured.brokerConfig.get(), "D:/state/config.json");
assert.equal(configured.brokerDir.get(), "D:/legacy-broker");
assert.equal(configured.python.get(), "/opt/python3");
assert.equal(configured.database.get(), "D:/vault.kdbx");

assert.throws(() => Config({ port: "18999" }), /port/);
assert.throws(() => Config({ stateDir: 42 }), /stateDir/);

// DSH checks top-level engines.dsh (not dsh.engines); the installed runtime
// resolves the lower bound from there.
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
assert.equal(pkg.engines.dsh, ">=0.3.0-rc.2 <0.4.0-0");
assert.equal(pkg.dsh.engines, undefined);

console.log("config schema tests passed");
