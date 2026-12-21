// Host-side BrokerClient lifecycle tests with a temp state dir and temp config.
// No real vault, token or network endpoint is used; the broker stays locked so
// keepassxc-cli is never invoked.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { BrokerClient, resolveConfig, resolvePaths } from "../lib/index.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const KP_JS = path.join(ROOT, "lib", "kp.js");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kpb-runtime-test-"));
const state = path.join(tmp, "state");
fs.mkdirSync(state, { recursive: true });
const oldDb = path.join(tmp, "old.kdbx");
const newDb = path.join(tmp, "new.kdbx");
fs.writeFileSync(oldDb, Buffer.from("fake-old-vault"));
fs.writeFileSync(newDb, Buffer.from("fake-new-vault"));
const fakeCli = path.join(tmp, "keepassxc-cli.exe");
fs.writeFileSync(fakeCli, "");
const cfgPath = path.join(tmp, "config.json");
const port = await new Promise((resolve, reject) => {
  const s = net.createServer();
  s.on("error", reject);
  s.listen(0, "127.0.0.1", () => {
    const p = s.address().port;
    s.close(() => resolve(p));
  });
});
fs.writeFileSync(
  cfgPath,
  JSON.stringify({
    host: "127.0.0.1",
    port,
    database: oldDb,
    keepassxc_cli: fakeCli,
    index_file: path.join(tmp, "index.md"),
    security: { auto_unlock: true, idle_lock_minutes: 30 },
    policy: { host_enforcement: "off", approve_unknown_hosts: false, approval_mode: "dsh" },
  }),
);
fs.writeFileSync(path.join(state, "master.dpapi"), Buffer.from("stale-blob"));

// --- legacy config migration discovery + relative path rewrite -------------
{
  const profiles = path.join(tmp, "profiles", "desktop");
  const newRoot = path.join(profiles, "node_modules", ".pnpm", "dsh-credential-bridge@0.4.0", "node_modules", "dsh-credential-bridge");
  const oldRoot = path.join(profiles, "node_modules", ".pnpm", "dsh-credential-bridge@0.3.3", "node_modules", "dsh-credential-bridge");
  const oldBroker = path.join(oldRoot, "broker");
  fs.mkdirSync(oldBroker, { recursive: true });
  const legacyDb = path.join(oldRoot, "vault.kdbx");
  fs.writeFileSync(legacyDb, Buffer.from("legacy-vault"));
  const legacyCfg = path.join(oldBroker, "config.json");
  fs.writeFileSync(
    legacyCfg,
    JSON.stringify({
      database: "vault.kdbx",
      paths_root: "..",
      index_file: "index.md",
      keepassxc_cli: "keepassxc-cli",
      port: 18765,
    }),
  );
  const migState = path.join(tmp, "migrated-state");
  const res = resolveConfig({ packageRoot: newRoot, stateDir: migState });
  assert.equal(res.migrated, true);
  const migrated = JSON.parse(fs.readFileSync(path.join(migState, "config.json"), "utf8"));
  assert.equal(migrated.database, legacyDb);
  assert.equal(migrated.index_file, path.join(oldRoot, "index.md"));
  assert.equal(migrated.keepassxc_cli, "keepassxc-cli");
  assert.equal("paths_root" in migrated, false);
  assert.equal(fs.existsSync(legacyCfg), true);
  const again = resolveConfig({ packageRoot: newRoot, stateDir: migState });
  assert.equal(again.migrated, false);
  assert.equal(again.created, false);
}

// --- legacy plugin Config.brokerDir + Config.database one-time migration ---
{
  const legacyBroker = path.join(tmp, "legacy-broker");
  fs.mkdirSync(legacyBroker, { recursive: true });
  const baseDb = path.join(legacyBroker, "base.kdbx");
  const overrideDb = path.join(tmp, "override.kdbx");
  fs.writeFileSync(baseDb, Buffer.from("base"));
  fs.writeFileSync(overrideDb, Buffer.from("override"));
  fs.writeFileSync(
    path.join(legacyBroker, "config.json"),
    JSON.stringify({ database: "base.kdbx", keepassxc_cli: fakeCli, port }),
  );
  const legacyState = path.join(tmp, "legacy-state");
  const legacyClient = new BrokerClient({
    stateDir: legacyState,
    brokerDir: legacyBroker,
    database: overrideDb,
  });
  const st = await legacyClient.status();
  assert.equal(st.online, false);
  const saved = JSON.parse(fs.readFileSync(path.join(legacyState, "config.json"), "utf8"));
  assert.equal(saved.database, overrideDb);
  assert.equal(fs.existsSync(path.join(legacyState, "legacy-plugin-database.migrated")), true);
  // A later change to the deprecated field must not keep overriding the panel-edited path.
  const later = new BrokerClient({ stateDir: legacyState, database: baseDb });
  await later.status();
  assert.equal(JSON.parse(fs.readFileSync(path.join(legacyState, "config.json"), "utf8")).database, overrideDb);
}

const client = new BrokerClient({ stateDir: state, brokerConfig: cfgPath });
try {
  const paths = resolvePaths({ stateDir: state, brokerConfig: cfgPath });
  assert.equal(paths.configPath, cfgPath);
  assert.equal(paths.brokerScript, path.join(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "..", "lib", "broker.js"));
  assert.equal(fs.existsSync(paths.brokerScript), true);

  let st = await client.status();
  assert.equal(st.online, false);
  assert.equal(st.service.engine, "node");
  assert.equal(st.service.engineReady, true);
  assert.equal(st.service.database, oldDb);
  assert.equal(st.service.databaseExists, true);
  assert.equal("brokerDir" in st.service, false);
  assert.equal("python" in st.service, false);

  let diag = await client.diagnostics();
  assert.equal(diag.online, false);
  assert.equal(diag.paths.database, oldDb);
  assert.equal("brokerScript" in diag.paths, false);
  assert.equal("python" in diag, false);

  // Offline path change: validate, persist atomically with backup, drop DPAPI.
  let r = await client.setDatabase(newDb);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.restartRequired, true);
  assert.equal(r.database.toLowerCase(), newDb.toLowerCase());
  assert.equal(JSON.parse(fs.readFileSync(cfgPath, "utf8")).database, newDb);
  assert.equal(fs.existsSync(cfgPath + ".bak"), true);
  assert.equal(fs.existsSync(path.join(state, "master.dpapi")), false);
  r = await client.setDatabase(path.join(tmp, "missing.kdbx"));
  assert.equal(r.ok, false);
  assert.match(r.error, /找不到凭证库文件/);
  r = await client.setDatabase(path.join(tmp, "not-a-vault.txt"));
  assert.equal(r.ok, false);
  assert.match(r.error, /\.kdbx/);

  // Offline write is refused when something is listening but no token exists.
  const phantom = net.createServer();
  await new Promise((resolve, reject) => {
    phantom.once("error", reject);
    phantom.listen(port, "127.0.0.1", resolve);
  });
  try {
    r = await client.setDatabase(oldDb);
    assert.equal(r.ok, false);
    assert.match(r.error, /端口仍在监听/);
    assert.equal(JSON.parse(fs.readFileSync(cfgPath, "utf8")).database, newDb);
  } finally {
    await new Promise((resolve) => phantom.close(resolve));
  }

  // Start the native broker (locked; keepassxc-cli is never called).
  const started = await client.startBroker();
  assert.equal(started.ok, true, JSON.stringify(started));
  assert.equal(started.online, true);
  assert.equal(started.locked, true);
  st = await client.status();
  assert.equal(st.online, true);
  assert.equal(st.health.database, newDb);
  assert.equal(st.health.version, "3.1.0");

  // Online path change through the broker: locked, config backup, applies immediately.
  r = await client.setDatabase(oldDb);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.vaultChanged, true);
  assert.equal(r.locked, true);
  st = await client.status();
  assert.equal(st.health.database, oldDb);
  assert.equal(st.health.locked, true);
  diag = await client.diagnostics();
  assert.equal(diag.online, true);
  assert.equal(diag.paths.database, oldDb);

  const restarted = await client.restartBroker();
  assert.equal(restarted.ok, true, JSON.stringify(restarted));
  assert.equal(restarted.locked, true);
  await client.call("POST", "/shutdown", {}, 5000);
  await new Promise((resolve) => setTimeout(resolve, 500));

  // A pre-0.4 Python broker still answering /health must be detected, not
  // mistaken for a successfully started native engine.
  const oldPort = await new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
  const oldBroker = http.createServer((req, res) => {
    if (req.method === "GET" && req.url === "/health") {
      const body = JSON.stringify({ ok: true, version: "2.0", locked: true });
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
      res.end(body);
      return;
    }
    const body = JSON.stringify({ ok: false, error: "未知路径 " + req.url });
    res.writeHead(404, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
    res.end(body);
  });
  await new Promise((resolve) => oldBroker.listen(oldPort, "127.0.0.1", resolve));
  try {
    const oldClient = new BrokerClient({ stateDir: state, brokerConfig: cfgPath, port: oldPort });
    const oldStatus = await oldClient.status();
    assert.equal(oldStatus.online, true);
    assert.equal(oldStatus.health.version, "2.0");
    assert.equal(oldStatus.service.needsRestart, true);
    const startedOld = await oldClient.startBroker();
    assert.equal(startedOld.ok, false);
    assert.equal(startedOld.online, true);
    assert.match(startedOld.error, /旧版 broker/);
    const dbSwitch = await oldClient.setDatabase(newDb);
    assert.equal(dbSwitch.ok, false);
    assert.match(dbSwitch.error, /版本较旧|重启/);
  } finally {
    await new Promise((resolve) => oldBroker.close(resolve));
  }

  // CLI error paths return a clean exit code and message, never an uncaught stack.
  const cli = spawnSync(process.execPath, [KP_JS, "status"], {
    env: { ...process.env, KP_STATE_DIR: state, KP_PORT: String(port) },
    encoding: "utf8",
    timeout: 30_000,
  });
  assert.equal(cli.status, 2, cli.stderr);
  assert.match(cli.stderr, /连不上 broker/);
  assert.ok(!/\n\s+at\s/.test(cli.stderr), cli.stderr);
} finally {
  try {
    await client.call("POST", "/shutdown", {}, 2000);
  } catch {
    /* not running */
  }
  await new Promise((resolve) => setTimeout(resolve, 300));
  fs.rmSync(tmp, { recursive: true, force: true });
}

// BrokerClient and CLI must settle on truncated responses and honour AbortSignal.
{
  const ctmp = fs.mkdtempSync(path.join(os.tmpdir(), "kpb-runtime-client-"));
  const cstate = path.join(ctmp, "client-state");
  fs.mkdirSync(cstate, { recursive: true });
  let slowClosed = false;
  const server = http.createServer((req, res) => {
    if (req.url === "/partial" || req.headers.authorization === "Bearer cli-token") {
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": "100" });
      res.write('{"ok":');
      setTimeout(() => res.destroy(), 20);
      return;
    }
    if (req.url === "/slow") {
      res.on("close", () => (slowClosed = true));
      return; // never answer
    }
    const body = JSON.stringify({ ok: true, version: "3.1.0", locked: true });
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
    res.end(body);
  });
  const withTimeout = (p, ms) =>
    Promise.race([p, sleep(ms).then(() => ({ timeout: true }))]);
  const runNode = (args, env, timeoutMs = 5000) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, args, { env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d));
      child.stderr.on("data", (d) => (stderr += d));
      const timer = setTimeout(() => child.kill(), timeoutMs);
      child.on("close", (code) => {
        clearTimeout(timer);
        resolve({ status: code, stdout, stderr });
      });
      child.on("error", (e) => {
        clearTimeout(timer);
        resolve({ status: null, stdout, stderr: stderr + String(e) });
      });
    });
  try {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    fs.writeFileSync(path.join(cstate, "token"), "client-token");
    fs.writeFileSync(path.join(cstate, "config.json"), JSON.stringify({
      host: "127.0.0.1", port, database: path.join(ctmp, "absent.kdbx"),
      keepassxc_cli: "keepassxc-cli", index_file: path.join(ctmp, "index.md"),
    }));
    const client = new BrokerClient({ stateDir: cstate });

    const ac = new AbortController();
    const slow = client.call("GET", "/slow", undefined, 5000, ac.signal);
    setTimeout(() => ac.abort(), 60);
    const aborted = await withTimeout(slow, 1500);
    assert.equal(aborted.timeout, undefined, "aborted call must settle promptly");
    assert.equal(aborted.status, 0);
    assert.equal(aborted.aborted, true);
    assert.match(aborted.error, /取消/);
    await sleep(100);
    assert.equal(slowClosed, true, "client abort must close the broker-side request");

    const truncated = await withTimeout(client.call("GET", "/partial", undefined, 3000), 2000);
    assert.equal(truncated.timeout, undefined, "truncated response must settle promptly");
    assert.equal(truncated.status, 0);
    assert.match(truncated.error, /响应|中止|不完整|中断|socket|hang/i);

    fs.writeFileSync(path.join(cstate, "token"), "cli-token");
    const cli = await runNode([KP_JS, "status"], { ...process.env, KP_STATE_DIR: cstate });
    assert.notEqual(cli.status, null, "CLI must not hang on a truncated response");
    assert.notEqual(cli.status, 0);
    assert.match(cli.stderr, /连不上|响应|中止|不完整|中断|连接/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(ctmp, { recursive: true, force: true });
  }
}

console.log("runtime tests passed");
