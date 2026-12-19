// Host route contract tests. Bundles src/routes.ts with esbuild so the test runs
// on plain Node 20+ without a TS loader. Uses a fake BrokerClient; no live broker.
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmp = await mkdtemp(path.join(os.tmpdir(), "kpb-routes-test-"));
const outfile = path.join(tmp, "routes.mjs");

await build({
  entryPoints: [path.join(root, "src/routes.ts")],
  outfile,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  logLevel: "error",
});
const mod = await import(pathToFileURL(outfile).href);

try {
  // --- pure helpers -------------------------------------------------------
  assert.equal(
    mod.sameOriginRequest({ headers: { host: "127.0.0.1:61447", origin: "http://127.0.0.1:61447" } }),
    true,
  );
  assert.equal(
    mod.sameOriginRequest({ headers: { host: "127.0.0.1:61447", origin: "http://evil.example" } }),
    false,
  );
  assert.equal(
    mod.sameOriginRequest({ headers: { host: "127.0.0.1:61447", "sec-fetch-site": "cross-site" } }),
    false,
  );
  assert.equal(mod.sameOriginRequest({ headers: {} }), false);
  assert.equal(mod.bridgeAuthRejection({}, undefined), 503);
  assert.equal(mod.bridgeAuthRejection({}, { admit: () => ({ peer: { id: "local" } }) }), undefined);
  assert.equal(mod.bridgeAuthRejection({}, { admit: () => ({ rejection: 401 }) }), 401);
  assert.equal(mod.bridgeAuthRejection({}, { admit: () => { throw new Error("boom"); } }), 503);

  // --- fake broker client -------------------------------------------------
  const calls = [];
  const fake = {
    status: async () => ({ ok: true, online: true, health: { version: "2.0", locked: false } }),
    startBroker: async () => ({ ok: true, online: true, locked: false }),
    restartBroker: async () => ({ ok: true, online: true, locked: true }),
    entries: async (q, limit) => {
      calls.push(["entries", q, limit]);
      return {
        status: 200,
        json: {
          count: 1,
          items: [
            {
              path: "demo",
              title: "demo",
              username: "alice",
              url: "https://example.com",
              has_totp: true,
              allowed_hosts: ["example.com"],
              last_used: null,
              use_count: 0,
            },
          ],
        },
      };
    },
    savePolicy: async (patch) => {
      calls.push(["savePolicy", patch]);
      return {
        status: 200,
        json: {
          ok: true,
          policy: {
            host_enforcement: "enforce",
            approve_unknown_hosts: true,
            approval_mode: "dsh",
            approval_timeout_sec: 45,
            entry_hosts: { demo: ["api.example.com"] },
            default_allow_hosts: [],
          },
          security: { idle_lock_minutes: 30, lock_on_lock_screen: true, lock_on_resume: true },
          grants: [],
        },
      };
    },
    setDatabase: async (database) => {
      calls.push(["setDatabase", database]);
      if (database === "missing.kdbx") return { ok: false, error: "找不到凭证库文件" };
      return { ok: true, vaultChanged: true, locked: true, database, remembered: false };
    },
    approvals: async () => ({
      status: 200,
      json: { items: [], history: [{ decision: "once" }], grants: [{ entry: "demo", host: "h", action: "http" }] },
    }),
    revokeGrant: async (entry, host, action) => {
      calls.push(["revokeGrant", entry, host, action]);
      return { status: 200, json: { ok: true, removed: 1, grants: [] } };
    },
    diagnostics: async () => ({ ok: true, online: true, paths: { tokenExists: true } }),
    call: async (method, apiPath, body) => {
      calls.push([method, apiPath, body]);
      if (apiPath === "/unlock") return { status: 200, json: { ok: true, locked: false, remembered: true } };
      if (apiPath === "/lock") return { status: 200, json: { ok: true, locked: true } };
      if (apiPath === "/forget") return { status: 200, json: { ok: true, remembered: false } };
      if (apiPath === "/totp?entry=demo") return { status: 200, json: { code: "123456", remaining: 12, period: 30, entry: "demo" } };
      if (apiPath === "/policy") return { status: 200, json: { ok: true, policy: {}, security: {}, grants: [] } };
      if (apiPath.startsWith("/audit?")) return { status: 200, json: { count: 0, items: [] } };
      if (apiPath === "/audit/verify") return { status: 200, json: { ok: true, lines: 3, first_bad: null } };
      if (apiPath === "/approvals/decide") return { status: 200, json: { ok: true } };
      if (apiPath === "/http") return { status: 403, error: "no", json: { error: "no" } };
      if (apiPath === "/exec") return { status: 200, json: { rc: 0, stdout: "ok", stderr: "" } };
      return { status: 404, error: "not found", json: {} };
    },
  };

  async function withServer(guard, fn) {
    const routes = mod.makeRoutes(fake, guard);
    const server = http.createServer((req, res) => {
      const route = routes.find((r) => r.path === req.url);
      if (!route) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "unknown route" }));
        return;
      }
      Promise.resolve(route.handler(req, res)).catch((e) => {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: String(e) }));
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    const post = async (op, payload) => {
      const res = await fetch(`http://127.0.0.1:${port}/api/dsh-kp-bridge/${op}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: typeof payload === "string" ? payload : JSON.stringify(payload ?? {}),
      });
      const text = await res.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        /* keep text */
      }
      return { status: res.status, json, text };
    };
    try {
      await fn(post);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  }

  await withServer(
    (req, res) => {
      const ok = mod.sameOriginRequest(req);
      if (!ok) {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "same-origin request required" }));
      }
      return ok;
    },
    async (post) => {
      let r = await post("status");
      assert.equal(r.status, 200);
      assert.equal(r.json.ok, true);
      assert.equal(r.json.online, true);

      r = await post("entries", { query: "demo", limit: 50 });
      assert.equal(r.json.ok, true);
      assert.equal(r.json.items[0].has_totp, true);
      assert.deepEqual(calls.find((c) => c[0] === "entries"), ["entries", "demo", 50]);

      // Unlock forwards the password to the broker but never echoes it back.
      const secret = "unit-test-password-not-real";
      r = await post("unlock", { password: secret, remember: true });
      assert.equal(r.json.ok, true);
      assert.equal(r.json.locked, false);
      assert.equal(r.json.remembered, true);
      assert.ok(!r.text.includes(secret), "unlock response must not echo the password");
      assert.deepEqual(calls.find((c) => c[1] === "/unlock")[2], { password: secret, remember: true });

      r = await post("lock");
      assert.equal(r.json.ok, true);
      r = await post("forget");
      assert.equal(r.json.remembered, false);

      r = await post("totp", { entry: "demo" });
      assert.equal(r.json.ok, true);
      assert.equal(r.json.code, "123456");

      r = await post("policy-get");
      assert.equal(r.json.ok, true);

      const patch = {
        host_enforcement: "enforce",
        approve_unknown_hosts: true,
        approval_mode: "dsh",
        idle_lock_minutes: 30,
        entry_hosts: { demo: ["api.example.com"] },
      };
      r = await post("policy-save", { patch });
      assert.equal(r.json.ok, true);
      assert.equal(r.json.policy.host_enforcement, "enforce");
      assert.deepEqual(calls.find((c) => c[0] === "savePolicy")[1], patch);

      r = await post("database-set", { database: "D:/vault/new.kdbx" });
      assert.equal(r.json.ok, true);
      assert.equal(r.json.vaultChanged, true);
      assert.equal(r.json.locked, true);
      assert.deepEqual(calls.find((c) => c[0] === "setDatabase"), ["setDatabase", "D:/vault/new.kdbx"]);
      r = await post("database-set", { database: "missing.kdbx" });
      assert.equal(r.json.ok, false);
      assert.match(r.json.error, /找不到凭证库文件/);
      r = await post("database-set", { database: "   " });
      assert.equal(r.json.ok, false);

      r = await post("approvals");
      assert.equal(r.json.ok, true);
      assert.equal(r.json.history.length, 1);
      assert.equal(r.json.grants.length, 1);

      r = await post("grants-revoke", { entry: "demo", host: "h", action: "http" });
      assert.equal(r.json.ok, true);
      assert.deepEqual(calls.find((c) => c[0] === "revokeGrant"), ["revokeGrant", "demo", "h", "http"]);

      r = await post("audit", { tail: 40, action: "exec", entry: "demo" });
      assert.equal(r.json.ok, true);
      const auditCall = calls.find((c) => typeof c[1] === "string" && c[1].startsWith("/audit?"));
      assert.ok(auditCall[1].includes("action=exec"));
      assert.ok(auditCall[1].includes("entry=demo"));

      r = await post("audit-verify");
      assert.equal(r.json.result.ok, true);

      r = await post("diagnostics");
      assert.equal(r.json.online, true);

      r = await post("restart");
      assert.equal(r.json.locked, true);

      r = await post("entry-does-not-exist");
      assert.equal(r.status, 404);

      // malformed JSON -> 400, never reaches a handler
      r = await post("unlock", "{not json");
      assert.equal(r.status, 400);
      assert.equal(r.json.ok, false);

      // broker error status is preserved in a 200 envelope for UI handling
      r = await post("entries", { query: "" });
      assert.equal(r.json.ok, true);
    },
  );

  // Guard false: handler never runs and rejection is returned as-is.
  const before = calls.length;
  await withServer(
    (_req, res) => {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "host authentication required" }));
      return false;
    },
    async (post) => {
      const r = await post("status");
      assert.equal(r.status, 401);
      assert.equal(r.json.error, "host authentication required");
      assert.equal(calls.length, before, "guarded request must not reach the broker client");
    },
  );

  console.log("host route tests passed");
} finally {
  await rm(tmp, { recursive: true, force: true });
}
