// DSH tool contract: every cred_* tool accepts exec.signal and forwards it to
// the BrokerClient call, returning promptly with a cancelled result when aborted.
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmp = await mkdtemp(path.join(os.tmpdir(), "kpb-tools-contract-"));
const outfile = path.join(tmp, "tools.mjs");
await build({
  entryPoints: [path.join(root, "src/tools.ts")],
  outfile,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  alias: { "@deepseek-ai/dsh-tools": path.join(root, "scripts/stub-dsh-tools.mjs") },
  logLevel: "error",
});

try {
  const { registerTools } = await import(pathToFileURL(outfile).href);
  const tools = new Map();
  const calls = [];
  let statusSignals = [];
  const signal = new AbortController().signal;
  const client = {
    async status(s) {
      statusSignals.push(s);
      return { online: false, aborted: false, error: "broker 未运行" };
    },
    async call(method, apiPath, body, timeoutMs, s) {
      calls.push({ method, apiPath, body, timeoutMs, signal: s });
      if (s?.aborted) return { status: 0, json: null, aborted: true, error: "请求已取消" };
      return { status: 423, json: { error: "locked" }, error: "locked" };
    },
  };
  const ctx = {
    tools: { register(tool) { tools.set(tool.name, tool); return () => {}; } },
    effect(fn) { return fn(); },
  };
  registerTools(ctx, client);
  const names = ["cred_status", "cred_list", "cred_http", "cred_exec", "cred_totp", "cred_audit"];
  assert.deepEqual([...tools.keys()], names);

  const exec = { signal };
  const run = (name, args) => tools.get(name).execute(args, exec);
  await run("cred_status", {});
  assert.equal(statusSignals[0], signal, "cred_status must forward exec.signal to status()");

  // cred_status must disclose every active auto-lock trigger, not just idle.
  const lockTools = new Map();
  registerTools(
    {
      tools: { register(tool) { lockTools.set(tool.name, tool); return () => {}; } },
      effect(fn) { return fn(); },
    },
    {
      async status() {
        return {
          online: true,
          health: {
            version: "0.7.1",
            locked: false,
            entries: 3,
            remembered: true,
            idle_lock_minutes: 0,
          },
          policy: {
            hostEnforcement: "off",
            approveUnknownHosts: false,
            approvalMode: "tk",
            idleLockMinutes: 0,
            lockOnLockScreen: true,
            lockOnResume: true,
            lockMode: "standard",
          },
        };
      },
      async call() {
        return { status: 200, json: { ok: true } };
      },
    },
  );
  const lockStatus = await lockTools.get("cred_status").execute({}, exec);
  assert.match(lockStatus, /空闲=关闭/, "cred_status should report the idle trigger");
  assert.match(lockStatus, /锁屏=开/, "cred_status should report the lock-screen trigger");
  assert.match(lockStatus, /睡眠唤醒=开/, "cred_status should report the sleep/resume trigger");
  assert.match(lockStatus, /仍会触发/, "cred_status should warn when idle is off but other triggers remain active");
  await run("cred_list", { query: "demo", limit: 5 });
  await run("cred_list", {});
  await run("cred_http", { entry: "demo", url: "http://127.0.0.1/", timeout_sec: 7 });
  await run("cred_exec", { entry: "demo", argv: ["curl", "http://127.0.0.1/"] });
  await run("cred_totp", { entry: "demo" });
  await run("cred_audit", { action: "verify" });
  await run("cred_audit", { limit: 5 });
  assert.equal(calls.length, 7);
  for (const c of calls) assert.equal(c.signal, signal, `${c.method} ${c.apiPath} lost exec.signal`);
  assert.deepEqual(
    calls.map((c) => c.apiPath),
    ["/search?q=demo", "/list", "/http", "/exec", "/totp?entry=demo", "/audit/verify", "/audit?tail=5"],
  );

  // Aborted calls settle with a cancelled message for every tool.
  const ac = new AbortController();
  ac.abort();
  const abortedClient = {
    async status(s) { return { online: false, aborted: s?.aborted === true, error: "请求已取消" }; },
    async call(method, apiPath, body, timeoutMs, s) {
      return s?.aborted
        ? { status: 0, json: null, aborted: true, error: "请求已取消" }
        : { status: 423, json: { error: "locked" }, error: "locked" };
    },
  };
  const abortedTools = new Map();
  registerTools(
    {
      tools: { register(tool) { abortedTools.set(tool.name, tool); return () => {}; } },
      effect(fn) { return fn(); },
    },
    abortedClient,
  );
  const abortedArgs = {
    cred_status: {},
    cred_list: {},
    cred_http: { entry: "demo", url: "http://127.0.0.1/" },
    cred_exec: { entry: "demo", argv: ["curl", "http://127.0.0.1/"] },
    cred_totp: { entry: "demo" },
    cred_audit: {},
  };
  const abortedExec = { signal: ac.signal };
  for (const name of names) {
    const out = await abortedTools.get(name).execute(abortedArgs[name], abortedExec);
    assert.match(String(out), /取消/, `${name}: ${out}`);
  }
} finally {
  await rm(tmp, { recursive: true, force: true });
}
console.log("tool contract tests passed");
