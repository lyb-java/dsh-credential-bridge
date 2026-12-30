// Native broker unit tests that MUST run without KeePassXC installed.
// They exercise config/security parsing, policy/approval state, lock epochs,
// config reload/rollback and the request guard with temporary fixtures only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { validatePackFiles } from "../scripts/pack-check.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const mod = await import(pathToFileURL(path.join(ROOT, "lib", "broker.js")).href);
const KP_JS = path.join(ROOT, "lib", "kp.js");
const MASTER = "kp-unit-master-2026";
const DEMO_PW = "unit-Secret-9xQ!";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Approval timers are intentionally unref()'d so a pending prompt cannot keep
// a broker process alive during shutdown. Tests that wait for a real timeout
// therefore need a referenced handle of their own (matters on Node 22/Linux).
const keepLoopAlive = async (fn) => {
  const keepAlive = setInterval(() => {}, 250);
  try {
    return await fn();
  } finally {
    clearInterval(keepAlive);
  }
};

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kpb-unit-"));
const fakeCli = path.join(tmp, "keepassxc-cli.exe");
fs.writeFileSync(fakeCli, "");
const db = path.join(tmp, "fixture.kdbx");
fs.writeFileSync(db, Buffer.from("not-a-real-vault"));
const secondDb = path.join(tmp, "second.kdbx");
fs.writeFileSync(secondDb, Buffer.from("not-a-real-vault-either"));

function baseCfg(extra = {}) {
  return {
    host: "127.0.0.1",
    port: 18765,
    database: db,
    keepassxc_cli: fakeCli,
    index_file: path.join(tmp, "index.md"),
    command_overrides: { node: process.execPath },
    write: { enabled: true },
    exec: {
      allowed_commands: ["curl", "ssh", "mysql", "psql"],
      denied_flags: ["-v", "--trace", "-K", "--config"],
      denied_substrings: ["ProxyCommand"],
      timeout_sec: 20,
    },
    security: {
      idle_lock_minutes: 0, auto_unlock: true, require_hello: false,
      lock_on_lock_screen: false, lock_on_resume: false,
      unlock_max_attempts: 3, unlock_lockout_sec: 2,
    },
    policy: {
      host_enforcement: "enforce", approve_unknown_hosts: false,
      approval_mode: "tk", approval_timeout_sec: 5,
      entry_hosts: { demo: ["127.0.0.1"] }, default_allow_hosts: [],
    },
    http: { timeout_sec: 20, max_response_bytes: 200_000 },
    ...extra,
  };
}

function makeVault(cfg, master = MASTER) {
  const v = new mod.Vault(cfg, [], master);
  // These tests are not about KeePassXC metadata; never spawn the CLI.
  v.findItem = async () => null;
  return v;
}

test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test("unit: keepassxc_cli bare command uses PATH; path values resolve from config", () => {
  const cfgDir = path.join(tmp, "cfg-dir");
  const binDir = path.join(tmp, "bin-dir");
  fs.mkdirSync(path.join(cfgDir, "tools"), { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  const fakeName = process.platform === "win32" ? "keepassxc-cli.exe" : "keepassxc-cli";
  const fake = path.join(binDir, fakeName);
  fs.writeFileSync(fake, "");
  const cfgPath = path.join(cfgDir, "config.json");
  fs.writeFileSync(cfgPath, JSON.stringify({
    database: "vault.kdbx",
    index_file: "index.md",
    keepassxc_cli: "keepassxc-cli",
  }));
  const oldPath = process.env.PATH;
  process.env.PATH = binDir + path.delimiter + (oldPath || "");
  try {
    const cfg = mod.loadConfig(cfgPath);
    const norm = (p) => (process.platform === "win32" ? p.toLowerCase() : p);
    assert.equal(norm(cfg.keepassxc_cli), norm(fake), "bare keepassxc-cli must resolve via PATH, not the config dir");
    assert.equal(cfg.database, path.join(cfgDir, "vault.kdbx"));
    assert.equal(cfg.index_file, path.join(cfgDir, "index.md"));
  } finally {
    process.env.PATH = oldPath;
  }

  const rel = path.join(cfgDir, "tools", "keepassxc-cli");
  fs.writeFileSync(rel, "");
  fs.writeFileSync(cfgPath, JSON.stringify({ keepassxc_cli: "./tools/keepassxc-cli" }));
  assert.equal(mod.loadConfig(cfgPath).keepassxc_cli, rel);
});

test("unit: missing config sections inherit strict template defaults; code minimums cannot be disabled", () => {
  const cfgPath = path.join(tmp, "minimal-config.json");
  fs.writeFileSync(cfgPath, JSON.stringify({
    exec: { allowed_commands: ["curl", "ssh"] },
    policy: {},
    security: {},
  }));
  const cfg = mod.loadConfig(cfgPath);
  assert.equal(cfg.policy.host_enforcement, "enforce");
  assert.equal(cfg.policy.approve_unknown_hosts, true);
  assert.equal(cfg.policy.approval_mode, "dsh");
  assert.equal(cfg.security.lock_on_lock_screen, true);
  assert.ok(cfg.exec.denied_flags.includes("-K"));
  assert.ok(cfg.exec.denied_flags.includes("--config"));
  assert.ok(cfg.exec.denied_substrings.some((s) => /proxycommand/i.test(s)));

  // Even an explicit empty denied_flags/denied_substrings cannot disable the
  // dangerous subset enforced in code.
  const tight = {
    exec: { allowed_commands: ["curl", "ssh"], denied_flags: [], denied_substrings: [] },
  };
  for (const argv of [
    ["curl", "-s", "-K", "evil.conf", "http://127.0.0.1/"],
    ["curl", "-sKevil.conf", "http://127.0.0.1/"],
    ["curl", "-s", "--config=evil.conf", "http://127.0.0.1/"],
    ["curl", "-s", "--proxy=http://evil:8080", "http://127.0.0.1/"],
    ["ssh", "-o", "ProxyCommand=evil", "host.example"],
    ["ssh", "-oProxyCommand=evil", "host.example"],
    ["ssh", "-o", "HostName=evil.example", "host.example"],
    ["ssh", "-o", "ProxyJump=evil.example", "host.example"],
    ["ssh", "-o", "PKCS11Provider=evil.so", "host.example"],
    ["ssh", "-o", "SecurityKeyProvider=evil", "host.example"],
    ["ssh", "-o", "IdentityAgent=evil.sock", "host.example"],
    ["ssh", "-J", "evil.example", "host.example"],
    ["ssh", "-F", "evil.conf", "host.example"],
    ["ssh", "-D", "1080", "host.example"],
    ["ssh", "-L", "8080:evil.example:80", "host.example"],
    ["ssh", "-R", "8080:evil.example:80", "host.example"],
  ]) {
    assert.ok(mod.validateArgv(tight, argv), JSON.stringify(argv));
  }
  assert.equal(mod.validateArgv(tight, ["curl", "-s", "http://127.0.0.1/"]), null);
  assert.equal(mod.validateArgv(tight, ["curl", "-dK", "http://127.0.0.1/"]), null);
  assert.equal(mod.validateArgv(tight, ["curl", "-dKEY=abc", "http://127.0.0.1/"]), null);
  assert.equal(mod.validateArgv(tight, ["ssh", "-o", "StrictHostKeyChecking=no", "host.example"]), null);
  assert.equal(mod.validateArgv(tight, ["ssh", "-o", "Port=2222", "host.example"]), null);
});

test("unit: ssh option-aware destination parsing defeats -B/-b/-s/-o bypasses", () => {
  let [hosts, err] = mod.extractDestinationsStrict(["ssh", "-B", "127.0.0.1", "evil.example"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["evil.example"]);
  [hosts, err] = mod.extractDestinationsStrict(["ssh", "-B127.0.0.1", "evil.example"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["evil.example"]);
  [hosts, err] = mod.extractDestinationsStrict(["ssh", "-b", "127.0.0.1", "-s", "evil.example", "127.0.0.1"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["evil.example"]);
  [hosts, err] = mod.extractDestinationsStrict(["ssh", "-o", "ProxyJump=allowed.example", "evil.example"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["evil.example"]);
  [hosts, err] = mod.extractDestinationsStrict(["ssh", "-p", "2222", "alice@host.example"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["host.example"]);
  [hosts, err] = mod.extractDestinationsStrict(["ssh", "-vv", "-s", "evil.example"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["evil.example"]);
  [hosts, err] = mod.extractDestinationsStrict(["ssh", "-W", "evil.example:22", "allowed.example"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["evil.example", "allowed.example"]);
  [, err] = mod.extractDestinationsStrict(["ssh", "-Z", "evil.example"]);
  assert.ok(err, "unknown ssh options must fail closed");
});

test("unit: policy approvals, idle lock, queue and grants", async () => {
  const cfg2 = baseCfg();
  cfg2.policy.approve_unknown_hosts = true;
  cfg2.security.idle_lock_minutes = 0.05;
  const unitState = path.join(tmp, "unit-state-1");
  const auditLog = new mod.AuditLog(unitState);
  const vault = makeVault(cfg2);
  assert.equal(vault.isLocked(), false);
  const calls = [];
  const approver = async ({ host }) => {
    calls.push(host);
    return host === "once.example" ? "once" : host === "locked.example" ? "until_lock" : "deny";
  };
  const b = new mod.Broker(cfg2, vault, "tok", auditLog, unitState, approver);
  let [ok] = await b.authorizeHost("demo", "127.0.0.1", "http", "");
  assert.equal(ok, true);
  assert.deepEqual(calls, []);
  [ok] = await b.authorizeHost("demo", "once.example", "http", "GET x");
  assert.equal(ok, true);
  [ok] = await b.authorizeHost("demo", "once.example", "http", "GET x");
  assert.equal(ok, true);
  assert.deepEqual(calls, ["once.example", "once.example"]);
  [ok] = await b.authorizeHost("demo", "locked.example", "http", "GET x");
  assert.equal(ok, true);
  [ok] = await b.authorizeHost("demo", "locked.example", "http", "GET x");
  assert.equal(ok, true);
  assert.equal(calls.filter((h) => h === "locked.example").length, 1);
  let [denied, why] = await b.authorizeHost("demo", "evil.example", "http", "GET x");
  assert.equal(denied, false);
  assert.match(why, /拒绝/);
  b.touch();
  assert.equal(b.autoLockIfIdle(b.lastActivity + 1), false);
  assert.equal(b.autoLockIfIdle(b.lastActivity + 3.5), true);
  assert.equal(vault.isLocked(), true);
  assert.equal(b.autoLockIfIdle(b.lastActivity + 100), false);
});

test("unit: DSH approval queue, deny/timeout, lock race and history", async () => {
  const cfg2 = baseCfg();
  cfg2.policy.approve_unknown_hosts = true;
  cfg2.policy.approval_mode = "dsh";
  cfg2.policy.approval_timeout_sec = 1;
  const unitState = path.join(tmp, "unit-state-2");
  const auditLog = new mod.AuditLog(unitState);
  const vault = makeVault(cfg2);
  const b = new mod.Broker(cfg2, vault, "tok", auditLog, unitState);
  let denied, why;
  const waitPending = async () => {
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline) {
      const items = b.listApprovals();
      if (items.length) return items;
      await sleep(20);
    }
    return [];
  };
  let result;
  let p = b.authorizeHost("demo", "novel.example", "http", "GET x").then((r) => (result = r));
  let pend = await waitPending();
  assert.equal(pend.length, 1);
  assert.equal(pend[0].entry, "demo");
  assert.equal(pend[0].host, "novel.example");
  assert.equal("event" in pend[0], false);
  assert.equal(b.decideApproval(pend[0].id, "until_lock"), true);
  assert.equal(b.decideApproval(pend[0].id, "once"), false);
  await p;
  assert.equal(result[0], true, String(result[1]));
  assert.ok(b.listGrants().some((g) => g.entry === "demo" && g.host === "novel.example" && g.action === "http"));
  assert.equal((await b.authorizeHost("demo", "novel.example", "http", ""))[0], true);
  p = b.authorizeHost("demo", "once.example", "http", "GET y").then((r) => (result = r));
  pend = await waitPending();
  assert.equal(b.decideApproval(pend[0].id, "once"), true);
  await p;
  assert.equal(result[0], true);
  assert.ok(!b.listGrants().some((g) => g.host === "once.example"));
  p = b.authorizeHost("demo", "deny.example", "http", "GET z").then((r) => (result = r));
  pend = await waitPending();
  assert.equal(b.decideApproval(pend[0].id, "deny"), true);
  await p;
  assert.equal(result[0], false);
  assert.equal(b.decideApproval("nope", "whatever"), false);
  [denied, why] = await keepLoopAlive(() => b.authorizeHost("demo", "slow.example", "http", "GET slow"));
  assert.equal(denied, false);
  assert.match(why, /拒绝/);
  assert.deepEqual(b.listApprovals(), []);
  p = b.authorizeHost("demo", "lockedlock.example", "http", "GET q").then((r) => (result = r));
  pend = await waitPending();
  b.vault.lock();
  b.denyAllApprovals();
  await p;
  assert.equal(result[0], false);
  assert.deepEqual(b.listApprovals(), []);
  const decisions = new Set(b.listApprovalHistory().map((h) => h.decision));
  assert.ok(["once", "until_lock", "deny", "timeout"].every((d) => decisions.has(d)), [...decisions].join(","));
  assert.ok(!b.listApprovalHistory().some((h) => "event" in h));
  assert.equal(b.revokeGrants("demo", "novel.example"), 1);
  assert.ok(!b.listGrants().some((g) => g.host === "novel.example"));
});

test("unit: approval resolving after lock then re-unlock never grants until_lock", async () => {
  const cfg2 = baseCfg();
  cfg2.policy.approve_unknown_hosts = true;
  cfg2.policy.approval_mode = "tk";
  const unitState = path.join(tmp, "unit-state-reunlock");
  const vault = makeVault(cfg2);
  // Simulate a full lock→unlock cycle without touching KeePassXC.
  vault.doUnlock = async (master) => {
    vault.pw = master;
    vault.locked = false;
    vault.unlockedAtSec = Date.now() / 1000;
  };
  const b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState, async () => {
    vault.lock();
    await vault.doUnlock(MASTER, true);
    return "until_lock";
  });
  const [ok, why] = await b.authorizeHost("demo", "race.example", "http", "GET");
  assert.equal(ok, false);
  assert.match(why, /锁定|重新解锁/);
  assert.equal(vault.isLocked(), false);
  assert.deepEqual(b.listGrants(), []);

  // Replacing the Vault object (config reload / vault switch) must also
  // invalidate a pending approval even if the new vault starts at epoch 0.
  let broker2;
  const original = makeVault(cfg2);
  broker2 = new mod.Broker(cfg2, original, "tok", new mod.AuditLog(unitState), unitState, async () => {
    broker2.vault = makeVault(cfg2);
    return "until_lock";
  });
  const [ok2, why2] = await broker2.authorizeHost("demo", "switch.example", "http", "GET");
  assert.equal(ok2, false);
  assert.match(why2, /锁定|重新解锁/);
  assert.deepEqual(broker2.listGrants(), []);
});

test("unit: cancelling a pending DSH approval withdraws it", async () => {
  const cfg2 = baseCfg();
  cfg2.policy.approve_unknown_hosts = true;
  cfg2.policy.approval_mode = "dsh";
  cfg2.policy.approval_timeout_sec = 30;
  const unitState = path.join(tmp, "unit-state-cancel-approval");
  const vault = makeVault(cfg2);
  const b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
  const ac = new AbortController();
  const p = b.authorizeHost("demo", "cancelled.example", "http", "GET", ac.signal);
  const deadline = Date.now() + 2000;
  while (!b.listApprovals().length && Date.now() < deadline) await sleep(10);
  assert.equal(b.listApprovals().length, 1);
  ac.abort();
  const [ok, why] = await p;
  assert.equal(ok, false);
  assert.match(why, /取消/);
  assert.deepEqual(b.listApprovals(), []);
  assert.deepEqual(b.listGrants(), []);
  assert.equal(b.listApprovalHistory()[0].decision, "deny");
});

test("unit: config reload keeps vault state, switches locked, validates paths", async () => {
  const altCfg = path.join(tmp, "alt-config.json");
  const data = baseCfg();
  fs.writeFileSync(altCfg, JSON.stringify(data));
  const cfg2 = structuredClone(data);
  cfg2._config_path = altCfg;
  const unitState = path.join(tmp, "unit-state-3");
  const vault = makeVault(cfg2);
  const b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
  data.policy.host_enforcement = "enforce";
  data.security.idle_lock_minutes = 33;
  fs.writeFileSync(altCfg, JSON.stringify(data));
  let res = await b.reloadConfig(mod.loadConfig);
  assert.equal(res.vaultChanged, false);
  assert.equal(b.cfg.policy.host_enforcement, "enforce");
  assert.equal(b.cfg.security.idle_lock_minutes, 33);
  assert.equal(vault.isLocked(), false);
  data.database = path.join(tmp, "no-such-vault.kdbx");
  fs.writeFileSync(altCfg, JSON.stringify(data));
  await assert.rejects(() => b.reloadConfig(mod.loadConfig), /凭证库文件不存在/);
  assert.equal(b.cfg.database, db);
  data.database = secondDb;
  fs.writeFileSync(altCfg, JSON.stringify(data));
  res = await b.reloadConfig(mod.loadConfig);
  assert.equal(res.vaultChanged, true);
  assert.equal(res.locked, true);
  assert.equal(b.vault.db, secondDb);
  assert.equal(b.vault.isLocked(), true);
  await assert.rejects(() => b.vault.listing(false, 0), /锁定/);
});

test("unit: policy update validates, backs up and preserves database", async () => {
  const altCfg = path.join(tmp, "policy-config.json");
  const data = baseCfg();
  fs.writeFileSync(altCfg, JSON.stringify(data));
  const cfg2 = structuredClone(data);
  cfg2._config_path = altCfg;
  const unitState = path.join(tmp, "unit-state-4");
  const vault = makeVault(cfg2);
  const b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
  const res = await b.updateSettings(
    {
      host_enforcement: "enforce",
      approve_unknown_hosts: true,
      approval_mode: "dsh",
      idle_lock_minutes: 30,
      entry_hosts: { demo: ["API.Example.com", "127.0.0.1", "api.example.com"] },
      lock_on_lock_screen: true,
      lock_on_resume: true,
    },
    mod.loadConfig,
  );
  assert.equal(res.ok, true);
  assert.equal(res.policy.host_enforcement, "enforce");
  assert.deepEqual(res.policy.entry_hosts, { demo: ["api.example.com", "127.0.0.1"] });
  assert.equal(res.security.idle_lock_minutes, 30);
  assert.equal(res.security.lock_on_lock_screen, true);
  assert.equal(vault.isLocked(), false);
  const raw = JSON.parse(fs.readFileSync(altCfg, "utf8"));
  assert.equal(raw.database, db);
  assert.equal(raw.policy.approval_mode, "dsh");
  assert.ok(fs.existsSync(altCfg + ".bak"));
  for (const badPatch of [
    { host_enforcement: "strict" },
    { entry_hosts: { demo: ["https://api.example.com/x"] } },
    { entry_hosts: { demo: "not-a-list" } },
    { idle_lock_minutes: 1441 },
    { approve_unknown_hosts: "yes" },
    { unknown_field: 1 },
  ]) {
    await assert.rejects(() => b.updateSettings(badPatch, mod.loadConfig));
  }
  assert.equal(JSON.parse(fs.readFileSync(altCfg, "utf8")).policy.host_enforcement, "enforce");
  assert.equal(b.cfg.policy.host_enforcement, "enforce");
});

test("unit: failed vault-path reload rolls config back and keeps the live Vault", async () => {
  const altCfg = path.join(tmp, "rollback-config.json");
  const data = baseCfg();
  fs.writeFileSync(altCfg, JSON.stringify(data));
  const cfg2 = structuredClone(data);
  cfg2._config_path = altCfg;
  const unitState = path.join(tmp, "unit-state-rollback");
  const vault = makeVault(cfg2);
  const b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
  const rollbackSecond = path.join(tmp, "rollback-second.kdbx");
  fs.writeFileSync(rollbackSecond, Buffer.from("dummy"));
  const broken = structuredClone(data);
  broken.keepassxc_cli = path.join(tmp, "missing-keepassxc-cli.exe");
  broken.database = db;
  const brokenText = JSON.stringify(broken, null, 2) + "\n";
  fs.writeFileSync(altCfg, brokenText);
  await assert.rejects(() => b.setDatabase(rollbackSecond, mod.loadConfig), /keepassxc-cli 不存在/);
  const after = JSON.parse(fs.readFileSync(altCfg, "utf8"));
  assert.equal(after.database, db);
  assert.equal(after.keepassxc_cli, broken.keepassxc_cli);
  assert.equal(b.vault.db, db);
  assert.equal(b.vault.isLocked(), false);
  assert.equal(b.cfg.database, db);
});

test("unit: session guards, usage index, override and approval race", async () => {
  const unitState = path.join(tmp, "unit-state-5");
  let cfg2 = baseCfg();
  cfg2.security.lock_on_resume = true;
  let vault = makeVault(cfg2);
  let b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
  assert.equal(b.checkSessionGuards(1000, 10), false);
  assert.equal(vault.isLocked(), false);
  assert.equal(b.checkSessionGuards(1095, 15), true);
  assert.equal(vault.isLocked(), true);
  cfg2 = baseCfg();
  cfg2.security.lock_on_lock_screen = true;
  vault = makeVault(cfg2);
  b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
  b.desktopProbe = () => false;
  assert.equal(b.checkSessionGuards(1000, 10), false);
  assert.equal(vault.isLocked(), false);
  b.desktopProbe = () => true;
  assert.equal(b.checkSessionGuards(1005, 15), true);
  assert.equal(vault.isLocked(), true);

  // --database override survives policy save/reload; vault stays unlocked.
  const altCfg = path.join(tmp, "override-config.json");
  const data = baseCfg();
  data.database = path.join(tmp, "wrong-db-in-config.kdbx");
  fs.writeFileSync(altCfg, JSON.stringify(data));
  const cfg3 = structuredClone(data);
  cfg3._config_path = altCfg;
  cfg3.database = db;
  cfg3._database_override = db;
  vault = makeVault(cfg3);
  b = new mod.Broker(cfg3, vault, "tok", new mod.AuditLog(unitState), unitState);
  const res = await b.updateSettings({ idle_lock_minutes: 31 }, mod.loadConfig);
  assert.equal(res.ok, true);
  assert.equal(res.vaultChanged, false);
  assert.equal(vault.isLocked(), false);
  assert.equal(b.vault.db, db);
  assert.equal(b.cfg.database, db);
  assert.equal(b.cfg._database_override, db);

  // usage_index counts real credential uses only.
  const usageDir = path.join(tmp, "usage-state");
  fs.mkdirSync(usageDir, { recursive: true });
  const auditFile = path.join(usageDir, "audit.log");
  const lines = [
    { action: "approve", entry: "demo", choice: "deny", ts: "2026-01-01T00:00:00+0800" },
    { action: "http", entry: "demo", status: 200, ts: "2026-01-01T00:00:01+0800" },
    { action: "exec", entry: "demo", rc: 0, ts: "2026-01-01T00:00:02+0800" },
    { action: "totp", entry: "demo", ts: "2026-01-01T00:00:03+0800" },
    { action: "grants-revoke", entry: "demo", ts: "2026-01-01T00:00:04+0800" },
    { action: "exec", entry: "demo", blocked: "x", ts: "2026-01-01T00:00:05+0800" },
    { action: "unlock", ok: true, ts: "2026-01-01T00:00:06+0800" },
  ];
  fs.writeFileSync(auditFile, lines.map((x) => JSON.stringify(x)).join("\n") + "\n");
  b.auditLog = new mod.AuditLog(usageDir);
  const idx = b.usageIndex();
  assert.equal(idx.entries.demo.count, 2);
  assert.equal(idx.entries.demo.last_used, "2026-01-01T00:00:02+0800");
  assert.equal(idx.last_unlock, "2026-01-01T00:00:06+0800");

  // Locking while an approval resolves as until_lock denies and keeps no grant.
  const raceCfg = baseCfg();
  raceCfg.policy.approve_unknown_hosts = true;
  raceCfg.policy.approval_mode = "tk";
  raceCfg.policy.approval_timeout_sec = 2;
  const raceVault = makeVault(raceCfg);
  const raceBroker = new mod.Broker(raceCfg, raceVault, "tok", new mod.AuditLog(unitState), unitState, async () => {
    raceVault.lock();
    return "until_lock";
  });
  const [ok, why] = await raceBroker.authorizeHost("demo", "race.example", "http", "GET");
  assert.equal(ok, false);
  assert.match(why, /锁定/);
  assert.deepEqual(raceBroker.listGrants(), []);
});

test("unit: DSH approvals timeout leaves deny history", async () => {
  const altCfg = path.join(tmp, "approval-config.json");
  const data = baseCfg();
  data.policy.approve_unknown_hosts = true;
  data.policy.approval_mode = "dsh";
  data.policy.approval_timeout_sec = 1;
  fs.writeFileSync(altCfg, JSON.stringify(data));
  const cfg2 = structuredClone(data);
  cfg2._config_path = altCfg;
  const unitState = path.join(tmp, "unit-state-6");
  const vault = makeVault(cfg2);
  const b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
  const [ok, why] = await keepLoopAlive(() => b.authorizeHost("demo", "novel.example", "http", "GET x"));
  assert.equal(ok, false);
  assert.match(why, /拒绝/);
  assert.deepEqual(b.listApprovals(), []);
  assert.equal(b.listApprovalHistory()[0].decision, "timeout");
});

test("unit: lock aborts in-flight secret and running credential command", async () => {
  const cfg = baseCfg();
  const v = makeVault(cfg);
  let release;
  const gate = new Promise((r) => (release = r));
  let entered;
  const enteredP = new Promise((r) => (entered = r));
  v.runCli = async () => {
    entered();
    await gate;
    return { rc: 0, out: DEMO_PW + "\n", err: "" };
  };
  const secretP = v.secret("demo");
  await enteredP;
  assert.equal(v.lock(), true);
  release();
  await assert.rejects(secretP, /锁定/);
  assert.equal(v.pw, null); // cleared, never the old password

  const v2 = makeVault(baseCfg());
  v2.runCli = async () => ({ rc: 0, out: DEMO_PW + "\n", err: "" });
  const runP = v2.runWithSecret("demo", ["node", "-e", "setTimeout(() => {}, 15000)"], false, 20);
  await sleep(250);
  assert.equal(v2.lock(), true);
  const outcome = await Promise.race([
    runP.then(() => ({ kind: "ok" }), (e) => ({ kind: "err", message: String(e?.message || e) })),
    sleep(3000).then(() => ({ kind: "timeout" })),
  ]);
  assert.equal(outcome.kind, "err", JSON.stringify(outcome));
  assert.match(outcome.message, /锁定/);

  // Lock between secret resolution and process start must prevent the spawn.
  const marker = path.join(tmp, "must-not-exist.txt");
  const v3 = makeVault(baseCfg());
  v3.runCli = async () => {
    v3.lock();
    return { rc: 0, out: DEMO_PW + "\n", err: "" };
  };
  await assert.rejects(
    () => v3.runWithSecret("demo", ["node", "-e", `require('fs').writeFileSync(${JSON.stringify(marker)}, 'x')`], false, 10),
    /锁定/,
  );
  assert.equal(fs.existsSync(marker), false);
});

test("unit: sshLoad never starts ssh-add after a lock during attachment export", async () => {
  const v = makeVault(baseCfg());
  v.attachments = async () => [{ name: "id_test" }];
  v.sshList = async () => ({ count: 0, keys: [], note: "" });
  v.runCli = async (args) => {
    if (args[0] === "attachment-export") {
      v.lock();
      return { rc: 0, out: "", err: "" };
    }
    return { rc: 0, out: "", err: "" };
  };
  let sshAddStarted = 0;
  v.runTracked = async () => {
    sshAddStarted++;
    return { rc: 0, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) };
  };
  await assert.rejects(() => v.sshLoad("demo", null, undefined), /锁定/);
  assert.equal(sshAddStarted, 0, "ssh-add must not run after the vault was locked");
});

test("unit: runProcess timeout kills a long-running child and settles after exit", async () => {
  const started = Date.now();
  const r = await mod.runProcess(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { timeoutMs: 150 });
  assert.equal(r.timedOut, true);
  assert.equal(r.rc, 124);
  assert.ok(Date.now() - started < 3000, `timeout settle took ${Date.now() - started}ms`);
});

test("unit: key-file vault switch cancels old in-flight work without claiming locked", async () => {
  const kfCfgPath = path.join(tmp, "keyfile-config.json");
  fs.writeFileSync(kfCfgPath, JSON.stringify(baseCfg({ database: secondDb })));
  const kfCfg = baseCfg({ _config_path: kfCfgPath });
  const oldVault = new mod.Vault(kfCfg, ["--no-password"], null);
  oldVault.findItem = async () => null;
  assert.equal(oldVault.isLocked(), false);
  assert.equal(oldVault.lock(), false, "--no-password vaults cannot report themselves locked");
  const op = oldVault.beginOperation();
  const b = new mod.Broker(kfCfg, oldVault, "tok", new mod.AuditLog(path.join(tmp, "kf-state")), path.join(tmp, "kf-state"));
  const res = await b.reloadConfig(mod.loadConfig);
  assert.equal(res.vaultChanged, true);
  assert.notEqual(b.vault, oldVault);
  assert.equal(op.signal.aborted, true, "old vault's in-flight operation must be aborted on switch");
  assert.equal(oldVault.epoch > 0, true);
  assert.equal(b.vault.isLocked(), false, "new key-file vault is usable without ignoring the old cancellation");
});

test("unit: HTTP request guard rejects Origin/Host/auth/method", async () => {
  const state = path.join(tmp, "guard-state");
  const cfg = baseCfg({ database: path.join(tmp, "absent.kdbx") });
  const vault = new mod.Vault(cfg, [], null); // locked: guard checks happen first
  const b = new mod.Broker(cfg, vault, "guard-token", new mod.AuditLog(state), state);
  const server = mod.createBrokerServer(b, () => {});
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const raw = (headers, method = "GET", pathName = "/health") =>
    new Promise((resolve) => {
      const req = http.request({ hostname: "127.0.0.1", port, path: pathName, method, headers }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
      });
      req.on("error", (e) => resolve({ status: 0, error: e }));
      req.end();
    });
  try {
    let r = await raw({ Origin: "http://evil.example", Authorization: "Bearer guard-token" });
    assert.equal(r.status, 403);
    r = await raw({ Host: "evil.example", Authorization: "Bearer guard-token" });
    assert.equal(r.status, 403);
    r = await raw({ Authorization: "Bearer wrong" });
    assert.equal(r.status, 401);
    r = await raw({ Authorization: "Bearer guard-token" }, "PUT", "/health");
    assert.equal(r.status, 405);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("unit: a locked vault surfaces as 423 on exec/http, not a policy 403", async () => {
  const state = path.join(tmp, "locked-denial-state");
  const cfg = baseCfg({ database: path.join(tmp, "absent.kdbx") });
  const vault = new mod.Vault(cfg, [], null); // no master password: locked
  const b = new mod.Broker(cfg, vault, "locked-token", new mod.AuditLog(state), state);
  const server = mod.createBrokerServer(b, () => {});
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const post = (pathName, payload) =>
    new Promise((resolve) => {
      const body = Buffer.from(JSON.stringify(payload));
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: pathName,
          method: "POST",
          headers: {
            Authorization: "Bearer locked-token",
            "Content-Type": "application/json",
            "Content-Length": body.length,
          },
        },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
        },
      );
      req.on("error", (e) => resolve({ status: 0, error: e }));
      req.end(body);
    });
  try {
    let r = await post("/exec", { entry: "demo", argv: ["curl", "http://127.0.0.1/x"] });
    assert.equal(r.status, 423, JSON.stringify(r.json));
    assert.match(r.json.error, /锁定/);
    r = await post("/http", { entry: "demo", url: "http://127.0.0.1/x" });
    assert.equal(r.status, 423, JSON.stringify(r.json));
    assert.match(r.json.error, /锁定/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("unit: POST /secret is authenticated, lock-aware, auditable and never logs the password", async () => {
  const state = path.join(tmp, "secret-release-state");
  const cfg = baseCfg({ database: path.join(tmp, "absent.kdbx") });
  cfg.security.secret_release_entries = ["db/app"];
  const vault = makeVault(cfg);
  vault.secret = async (entry) => {
    if (entry !== "db/app") throw new Error("not found");
    return DEMO_PW;
  };
  const auditLog = new mod.AuditLog(state);
  const b = new mod.Broker(cfg, vault, "secret-token", auditLog, state);
  const server = mod.createBrokerServer(b, () => {});
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const post = (payload, token = "secret-token") =>
    new Promise((resolve) => {
      const body = Buffer.from(JSON.stringify(payload));
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/secret",
          method: "POST",
          headers: {
            Authorization: "Bearer " + token,
            "Content-Type": "application/json",
            "Content-Length": body.length,
          },
        },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () =>
            resolve({
              status: res.statusCode,
              headers: res.headers,
              json: JSON.parse(Buffer.concat(chunks).toString("utf8")),
            }),
          );
        },
      );
      req.on("error", (e) => resolve({ status: 0, error: e }));
      req.end(body);
    });
  try {
    let r = await post({ entry: "db/app", consumer: "jdbc-mcp-guard", connection: "app", host: "db.local" });
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.equal(r.json.password, DEMO_PW);
    assert.equal(r.headers["cache-control"], "no-store");

    const auditRaw = fs.readFileSync(path.join(state, "audit.log"), "utf8");
    assert.match(auditRaw, /"action":"secret-release"/);
    assert.match(auditRaw, /"consumer":"jdbc-mcp-guard"/);
    assert.ok(!auditRaw.includes(DEMO_PW), "password must never enter the audit log");

    r = await post({ entry: "db/app" }, "wrong-token");
    assert.equal(r.status, 401);
    r = await post({ entry: "-bad" });
    assert.equal(r.status, 400);

    // Per-entry allowlist: a non-listed entry is denied and never read.
    r = await post({ entry: "db/other" });
    assert.equal(r.status, 403, JSON.stringify(r.json));
    assert.match(r.json.error, /secret_release_entries/);
    assert.ok(!("password" in r.json));
    const denyRaw = fs.readFileSync(path.join(state, "audit.log"), "utf8");
    assert.match(denyRaw, /"error":"not-allowlisted"/);

    // An empty / missing allowlist means "deny every entry".
    cfg.security.secret_release_entries = [];
    r = await post({ entry: "db/app" });
    assert.equal(r.status, 403, JSON.stringify(r.json));
    assert.ok(!("password" in r.json));
    cfg.security.secret_release_entries = ["db/app"];

    b.cfg.security.allow_secret_release = false;
    r = await post({ entry: "db/app" });
    assert.equal(r.status, 403, JSON.stringify(r.json));
    assert.match(r.json.error, /禁用/);
    b.cfg.security.allow_secret_release = true;

    // Audit write failure must fail closed: no password is returned.
    const realAppend = auditLog.append;
    auditLog.append = () => false;
    r = await post({ entry: "db/app" });
    assert.equal(r.status, 500, JSON.stringify(r.json));
    assert.match(r.json.error, /拒绝释放密码|审计/);
    assert.ok(!JSON.stringify(r.json).includes(DEMO_PW));
    auditLog.append = realAppend;

    vault.lock();
    r = await post({ entry: "db/app" });
    assert.equal(r.status, 423, JSON.stringify(r.json));
    assert.match(r.json.error, /锁定/);
    assert.ok(!JSON.parse(fs.readFileSync(path.join(state, "audit.log"), "utf8").trim().split("\n").pop()).error?.includes(DEMO_PW));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("unit: dsh_session lock mode suppresses auto-lock, auto-unlock and DPAPI remembering", async () => {
  const altCfg = path.join(tmp, "session-mode-config.json");
  const data = baseCfg();
  data.security.idle_lock_minutes = 30;
  data.security.lock_on_lock_screen = true;
  data.security.lock_on_resume = true;
  fs.writeFileSync(altCfg, JSON.stringify(data));
  const cfg2 = structuredClone(data);
  cfg2._config_path = altCfg;
  const unitState = path.join(tmp, "unit-state-session");
  fs.mkdirSync(unitState, { recursive: true });
  const masterFile = path.join(unitState, "master.dpapi");
  fs.writeFileSync(masterFile, Buffer.from("stale-blob"));
  const vault = makeVault(cfg2);
  vault.doUnlock = async (master) => {
    vault.pw = master;
    vault.locked = false;
    vault.unlockedAtSec = Date.now() / 1000;
  };
  const b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
  b.desktopProbe = () => true;

  // Standard mode: idle auto-lock still fires.
  b.touch();
  assert.equal(b.autoLockIfIdle(b.lastActivity + 1801), true);
  assert.equal(vault.isLocked(), true);
  await vault.doUnlock(MASTER);
  assert.equal(vault.isLocked(), false);

  // Switching to session-keep mode drops any stale DPAPI blob immediately.
  const res = await b.updateSettings({ lock_mode: "dsh_session" }, mod.loadConfig);
  assert.equal(res.security.lock_mode, "dsh_session");
  assert.equal(fs.existsSync(masterFile), false);
  assert.equal(vault.isLocked(), false);

  // Idle, lock-screen and resume guards no longer lock while the process lives.
  b.guardClock = [1000, 10];
  assert.equal(b.autoLockIfIdle(b.lastActivity + 24 * 3600), false);
  assert.equal(b.checkSessionGuards(1000, 10), false);
  assert.equal(b.checkSessionGuards(2000, 500), false);
  assert.equal(b.desktopProbe(), true);
  assert.equal(b.checkSessionGuards(3000, 900), false);
  assert.equal(vault.isLocked(), false);
  // 真正的 PowerShell 锁屏监听走独立的 shouldWatchLockScreen/lockOnLockScreen
  // 路径（不走上面的 desktopProbe），会话保持模式下也必须关闭且忽略残留事件。
  assert.equal(b.shouldWatchLockScreen(), false);
  assert.equal(b.lockOnLockScreen(), false);
  assert.equal(vault.isLocked(), false);

  // No DPAPI auto-unlock and no fresh remembered master in this mode.
  const auto = await b.tryAutoUnlock(null);
  assert.equal(auto.master, null);
  assert.match(auto.note || "", /会话保持/);
  await assert.rejects(() => b.rememberPassword("x"), /会话保持/);

  // Manual lock still works and bumps to locked.
  assert.equal(b.lockNow("manual"), true);
  assert.equal(vault.isLocked(), true);

  // Switching back to standard restores the configured idle lock and purges
  // any leftover blob from the session-keep period.
  fs.writeFileSync(masterFile, Buffer.from("leftover"));
  const back = await b.updateSettings({ lock_mode: "standard" }, mod.loadConfig);
  assert.equal(back.security.lock_mode, "standard");
  assert.equal(fs.existsSync(masterFile), false);
  await vault.doUnlock(MASTER);
  b.touch();
  assert.equal(b.shouldWatchLockScreen(), true);
  assert.equal(b.lockOnLockScreen(), true);
  assert.equal(vault.isLocked(), true);
  await vault.doUnlock(MASTER);
  b.touch();
  assert.equal(b.autoLockIfIdle(b.lastActivity + 1801), true);
  assert.equal(vault.isLocked(), true);
});

test("unit: session lock mode HTTP contract ignores remember and reports mode/owner fields", async () => {
  const altCfg = path.join(tmp, "session-http-config.json");
  const data = baseCfg();
  data.security.lock_mode = "dsh_session";
  data.security.idle_lock_minutes = 30;
  data.security.lock_on_lock_screen = true;
  data.security.lock_on_resume = true;
  fs.writeFileSync(altCfg, JSON.stringify(data));
  const cfg2 = structuredClone(data);
  cfg2._config_path = altCfg;
  const unitState = path.join(tmp, "unit-state-session-http");
  fs.mkdirSync(unitState, { recursive: true });
  const masterFile = path.join(unitState, "master.dpapi");
  const vault = makeVault(cfg2);
  vault.entryCount = () => 0;
  vault.doUnlock = async (master) => {
    vault.pw = master;
    vault.locked = false;
    vault.unlockedAtSec = Date.now() / 1000;
  };
  const auditLog = new mod.AuditLog(unitState);
  const b = new mod.Broker(cfg2, vault, "secret-token", auditLog, unitState);
  vault.entryCount = () => 0;
  const server = mod.createBrokerServer(b, () => {});
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const req = (method, apiPath, payload) =>
    new Promise((resolve) => {
      const body = payload === undefined ? null : Buffer.from(JSON.stringify(payload));
      const r = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: apiPath,
          method,
          headers: {
            Authorization: "Bearer secret-token",
            ...(body ? { "Content-Type": "application/json", "Content-Length": body.length } : {}),
          },
        },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
        },
      );
      r.on("error", (e) => resolve({ status: 0, json: null, error: e }));
      if (body) r.write(body);
      r.end();
    });
  try {
    // Even a stale on-disk blob is invisible in session mode.
    fs.writeFileSync(masterFile, Buffer.from("stale-blob-not-counted"));
    let r = await req("GET", "/health");
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.equal(r.json.lock_mode, "dsh_session");
    assert.equal(r.json.managed, false);
    assert.equal(r.json.owner_pid, null);
    assert.equal(r.json.remembered, false);
    assert.equal(r.json.remembered_at, null);
    r = await req("GET", "/policy");
    assert.equal(r.json.security.lock_mode, "dsh_session");

    fs.rmSync(masterFile, { force: true });
    vault.lock();
    assert.equal(vault.isLocked(), true);
    r = await req("POST", "/unlock", { password: MASTER, remember: true });
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.equal(r.json.locked, false);
    assert.equal(r.json.remembered, false, "session mode must not report a remembered master");
    assert.equal(r.json.remember_ignored, true);
    assert.equal(fs.existsSync(masterFile), false, "session mode must not write master.dpapi");

    // Policy API switches the mode back and reports it in the snapshot.
    r = await req("POST", "/policy", { lock_mode: "standard" });
    assert.equal(r.status, 200, JSON.stringify(r.json));
    assert.equal(r.json.security.lock_mode, "standard");
    r = await req("GET", "/health");
    assert.equal(r.json.lock_mode, "standard");
    r = await req("POST", "/policy", { lock_mode: "forever" });
    assert.equal(r.status, 400);
    assert.match(r.json.error, /lock_mode/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("unit: pack gate rejects sensitive or unexpected files inside src/ and lib/", () => {
  const report = validatePackFiles([
    "src/broker/config.ts",
    "src/leak.kdb",
    "src/leak.kdbx-wal",
    "src/id_rsa",
    "src/config.json",
    "lib/index.js",
    "lib/extra.bin",
    "broker/config.json",
  ]);
  for (const bad of [
    "src/leak.kdb",
    "src/leak.kdbx-wal",
    "src/id_rsa",
    "src/config.json",
    "lib/extra.bin",
    "broker/config.json",
  ]) {
    assert.ok(report.violations.includes(bad) || report.unexpected.includes(bad), bad);
  }
  assert.ok(report.violations.includes("src/leak.kdb"));
  assert.ok(report.violations.includes("src/leak.kdbx-wal"));
  assert.ok(report.violations.includes("src/id_rsa"));
  assert.ok(report.violations.includes("src/config.json"));
  assert.ok(report.unexpected.includes("lib/extra.bin"));
  assert.ok(!report.violations.includes("src/broker/config.ts"));
  assert.ok(!report.unexpected.includes("src/broker/config.ts"));
});
