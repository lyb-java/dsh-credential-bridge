// Host-side BrokerClient lifecycle tests with a temp state dir and temp config.
// No real vault, token or network endpoint is used; the broker stays locked so
// keepassxc-cli is never invoked.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import { BrokerClient, resolvePaths } from "../lib/index.js";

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

  // Start the native broker (locked; keepassxc-cli is never called).
  const started = await client.startBroker();
  assert.equal(started.ok, true, JSON.stringify(started));
  assert.equal(started.online, true);
  assert.equal(started.locked, true);
  st = await client.status();
  assert.equal(st.online, true);
  assert.equal(st.health.database, newDb);
  assert.equal(st.health.version, "3.0.0");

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
} finally {
  try {
    await client.call("POST", "/shutdown", {}, 2000);
  } catch {
    /* not running */
  }
  await new Promise((resolve) => setTimeout(resolve, 300));
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log("runtime tests passed");
