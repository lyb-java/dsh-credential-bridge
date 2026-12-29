// DSH 0.3 vs 0.4 connection authentication service keys.
// Bundles src/auth-context.ts with esbuild so the test runs on plain Node.
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmp = await mkdtemp(path.join(os.tmpdir(), "kpb-auth-ctx-"));
const outfile = path.join(tmp, "auth-context.mjs");
await build({
  entryPoints: [path.join(root, "src/auth-context.ts")],
  outfile,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  logLevel: "error",
});

try {
  const { bindConnectionAuthContext } = await import(pathToFileURL(outfile).href);

  function host(knownKeys) {
    const calls = [];
    const effects = [];
    return {
      calls,
      effects,
      inject(deps, cb) {
        calls.push(deps);
        if (deps.every((k) => knownKeys.includes(k))) {
          cb({
            id: deps.join("+"),
            inject(deps2, cb2) {
              /* nested inject unused here */
            },
            effect(fn) {
              effects.push(fn);
              return fn();
            },
          });
        }
        // Unknown keys never resolve, like Cordis waiting for a service.
      },
    };
  }

  // DSH 0.3 only knows the dotted key (colon key silently never fires).
  {
    const sctx = host(["connection.authentication"]);
    const bound = [];
    bindConnectionAuthContext(sctx, (c) => bound.push(c.id));
    assert.deepEqual(sctx.calls, [["connection:authentication"], ["connection.authentication"]]);
    assert.deepEqual(bound, ["connection.authentication"]);
  }

  // DSH 0.4 prefers the colon key; legacy dotted key may also fire via the
  // normalization shim, but only the first resolved context may be bound.
  {
    const sctx = host(["connection:authentication", "connection.authentication"]);
    const bound = [];
    const disposed = [];
    bindConnectionAuthContext(sctx, (c) => bound.push(c.id), (c) => disposed.push(c.id));
    assert.deepEqual(bound, ["connection:authentication"]);
    // First resolved context's effect disposer resets the binding.
    const cleanup = sctx.effects[0]();
    cleanup();
    assert.deepEqual(disposed, ["connection:authentication"]);
  }

  // A 0.4 host that only resolves the new colon key still works.
  {
    const sctx = host(["connection:authentication"]);
    const bound = [];
    bindConnectionAuthContext(sctx, (c) => bound.push(c.id));
    assert.deepEqual(bound, ["connection:authentication"]);
  }

  // No inject function (older/minimal host): no throw, no binding.
  {
    const bound = [];
    bindConnectionAuthContext({}, (c) => bound.push(c));
    assert.deepEqual(bound, []);
  }

  // An inject throwing for an unknown key must not stop the fallback key.
  {
    const known = host(["connection.authentication"]);
    const bound = [];
    bindConnectionAuthContext(
      {
        inject(deps, cb) {
          if (deps[0].includes(":")) throw new Error("unknown service key");
          known.inject(deps, cb);
        },
      },
      (c) => bound.push(c.id),
    );
    assert.deepEqual(bound, ["connection.authentication"]);
  }
  console.log("auth-context tests passed");
} finally {
  await rm(tmp, { recursive: true, force: true }).catch(() => {});
}
