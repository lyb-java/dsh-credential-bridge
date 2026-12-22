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
import { fileURLToPath, pathToFileURL } from "node:url";
import { BrokerClient, resolveConfig, resolvePaths, retireLegacyAutostart } from "../lib/index.js";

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
  // Legacy Windows login-autostart shortcut cleanup (uses APPDATA, temp dir here).
  if (process.platform === "win32") {
    const fakeAppData = path.join(tmp, "appdata");
    const fakeStartup = path.join(fakeAppData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
    fs.mkdirSync(fakeStartup, { recursive: true });
    const lnk = path.join(fakeStartup, "KP-Broker.lnk");
    fs.writeFileSync(lnk, "legacy shortcut placeholder");
    const oldAppData = process.env.APPDATA;
    process.env.APPDATA = fakeAppData;
    try {
      assert.equal(retireLegacyAutostart(), true);
      assert.equal(fs.existsSync(lnk), false);
      assert.equal(retireLegacyAutostart(), false, "cleanup is idempotent");
    } finally {
      if (oldAppData === undefined) delete process.env.APPDATA;
      else process.env.APPDATA = oldAppData;
    }
  }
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
  assert.equal(st.health.version, "3.2.0");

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
    const body = JSON.stringify({ ok: true, version: "3.2.0", locked: true });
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

// DSH-owned broker lifetime: starts as a managed child, survives a plugin
// module reload by adoption, starts locked in dsh_session mode even when a
// DPAPI blob exists, and exits when its DSH host dies without any /shutdown.
{
  const mroot = fs.mkdtempSync(path.join(os.tmpdir(), "kpb-managed-"));
  const mstate = path.join(mroot, "state");
  fs.mkdirSync(mstate, { recursive: true });
  const mvault = path.join(mroot, "fake.kdbx");
  fs.writeFileSync(mvault, Buffer.from("not-a-real-vault"));
  const mcli = path.join(mroot, "keepassxc-cli.exe");
  fs.writeFileSync(mcli, "");
  const mport = await new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
  const mcfg = path.join(mroot, "config.json");
  fs.writeFileSync(
    mcfg,
    JSON.stringify({
      host: "127.0.0.1",
      port: mport,
      database: mvault,
      keepassxc_cli: mcli,
      index_file: path.join(mroot, "index.md"),
      security: {
        idle_lock_minutes: 0.05,
        lock_mode: "dsh_session",
        auto_unlock: true,
        lock_on_lock_screen: true,
        lock_on_resume: true,
      },
      policy: { host_enforcement: "off", approve_unknown_hosts: false, approval_mode: "dsh" },
    }),
  );
  fs.writeFileSync(path.join(mstate, "master.dpapi"), Buffer.from("stale-dpapi-must-not-auto-unlock"));
  const libUrl = pathToFileURL(path.join(ROOT, "lib", "index.js")).href;
  const hostScript = path.join(mroot, "host-fixture.mjs");
  fs.writeFileSync(
    hostScript,
    [
      `import { BrokerClient } from ${JSON.stringify(libUrl)};`,
      `const opts = { stateDir: ${JSON.stringify(mstate)}, brokerConfig: ${JSON.stringify(mcfg)} };`,
      "const first = new BrokerClient(opts, { managedByDsh: true });",
      "const r1 = await first.startBroker();",
      `const again = await import(${JSON.stringify(libUrl + "?reload=1")});`,
      "const second = new again.BrokerClient(opts, { managedByDsh: true });",
      "const r2 = await second.startBroker();",
      "const st = await second.status();",
      "const r3 = await second.restartBroker();",
      "const st3 = await second.status();",
      "console.log('RESULT ' + JSON.stringify({ r1, r2, r3, online: st.online, version: st.health?.version, managed: st.health?.managed, owner: st.health?.owner_pid, locked: st.health?.locked, lock_mode: st.health?.lock_mode, online3: st3.online, version3: st3.health?.version, managed3: st3.health?.managed, owner3: st3.health?.owner_pid }));",
      "setInterval(() => {}, 1000);",
    ].join("\n"),
    "utf8",
  );
  const host = spawn(process.execPath, [hostScript], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
  let hostOut = "";
  let hostErr = "";
  host.stdout.on("data", (d) => (hostOut += d));
  host.stderr.on("data", (d) => (hostErr += d));
  const view = new BrokerClient({ stateDir: mstate, brokerConfig: mcfg });
  try {
    const deadline = Date.now() + 30_000;
    let line = null;
    while (Date.now() < deadline) {
      line = hostOut.split(/\r?\n/).find((l) => l.startsWith("RESULT "));
      if (line) break;
      if (host.exitCode !== null) throw new Error("managed host exited early: " + hostErr);
      await sleep(200);
    }
    assert.ok(line, "host did not report start result: " + hostErr);
    const res = JSON.parse(line.slice(7));
    assert.equal(res.r1.ok, true, JSON.stringify(res));
    assert.equal(res.r1.online, true);
    assert.equal(res.r2.ok, true, JSON.stringify(res));
    assert.equal(res.online, true);
    assert.equal(res.version, "3.2.0");
    assert.equal(res.managed, true);
    assert.equal(res.owner, host.pid);
    assert.equal(res.locked, true, "session mode must start locked even when a DPAPI blob exists");
    assert.equal(res.lock_mode, "dsh_session");
    // A managed /shutdown must release the IPC channel and actually exit so
    // restart can bring up a fresh DSH-owned broker.
    assert.equal(res.r3.ok, true, JSON.stringify(res));
    assert.equal(res.online3, true);
    assert.equal(res.version3, "3.2.0");
    assert.equal(res.managed3, true);
    assert.equal(res.owner3, host.pid);
    const h = await view.health();
    assert.equal(h.status, 200, JSON.stringify(h.json));
    assert.equal(h.json.managed, true);
    assert.equal(h.json.owner_pid, host.pid);

    // Kill the DSH host abruptly: no plugin dispose and no /shutdown call.
    const exited = host.exitCode !== null ? Promise.resolve() : new Promise((resolve) => host.once("exit", resolve));
    host.kill();
    await exited;
    const stopDeadline = Date.now() + 10_000;
    let stopped = false;
    while (Date.now() < stopDeadline) {
      const after = await view.health();
      if (!(after.status === 200 && after.json?.ok === true)) {
        stopped = true;
        break;
      }
      await sleep(250);
    }
    assert.equal(stopped, true, "managed broker must exit after its DSH host dies");
    // Abrupt host death may terminate the broker immediately (Windows job)
    // instead of letting it write a graceful stop record; the invariant under
    // test is that it does not keep serving. The start record proves it ran
    // as a DSH-owned process.
    const audit = fs.readFileSync(path.join(mstate, "audit.log"), "utf8");
    assert.match(audit, /"action":"start"[^\n]*"managed":true/);
  } finally {
    try {
      host.kill();
    } catch {
      /* already gone */
    }
    try {
      await view.call("POST", "/shutdown", {}, 1500);
    } catch {
      /* already gone */
    }
    await sleep(300);
    fs.rmSync(mroot, { recursive: true, force: true });
  }
}

console.log("runtime tests passed");
