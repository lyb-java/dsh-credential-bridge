// Config schema contract test for the built Host bundle. Runs after `pnpm build`
// in CI; verifies the exported Schemastery schema validates the row config and
// keeps every supported override optional and volatile.
import assert from "node:assert/strict";
import { Config, apply, inject } from "../lib/index.js";

assert.deepEqual(inject, ["tools"]);
assert.equal(typeof apply, "function");

const keys = ["brokerConfig", "stateDir", "port"];
const empty = Config({});
for (const key of keys) {
  assert.equal(typeof empty[key]?.get, "function", `${key} is a volatile field`);
  assert.equal(empty[key].get(), undefined, `${key} is optional`);
}

const configured = Config({ port: 18999, stateDir: "D:/state", brokerConfig: "D:/state/config.json" });
assert.equal(configured.port.get(), 18999);
assert.equal(configured.stateDir.get(), "D:/state");
assert.equal(configured.brokerConfig.get(), "D:/state/config.json");

assert.throws(() => Config({ port: "18999" }), /port/);
assert.throws(() => Config({ stateDir: 42 }), /stateDir/);

console.log("config schema tests passed");
