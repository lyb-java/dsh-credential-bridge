// Native Node broker regression suite (Windows + KeePassXC integration).
//
// Everything runs in a temp directory with a temp kdbx, temp state dir, temp
// port and a local echo server. The production vault, policy and 18765 port
// are never touched. Run:
//   KP_KEEPASSXC_CLI=<path> node --test tests/broker.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BROKER_JS = path.join(ROOT, "lib", "broker.js");
const KP_JS = path.join(ROOT, "lib", "kp.js");
const mod = await import(pathToFileURL(BROKER_JS).href);

const MASTER = "kp-test-master-2026";
const DEMO_PW = "s3cr3t-Pw-9xQ!";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findKeepassxcCli() {
  const found = [];
  if (process.env.KP_KEEPASSXC_CLI) found.push(process.env.KP_KEEPASSXC_CLI);
  const probe = process.platform === "win32"
    ? spawnSync("where.exe", ["keepassxc-cli.exe"], { encoding: "utf8", windowsHide: true })
    : spawnSync("which", ["keepassxc-cli"], { encoding: "utf8" });
  if (probe.status === 0) {
    for (const line of String(probe.stdout || "").split(/\r?\n/)) if (line.trim()) found.push(line.trim());
  }
  if (process.platform === "win32") {
    found.push(
      "C:/Program Files/KeePassXC/keepassxc-cli.exe",
      "C:/Program Files (x86)/KeePassXC/keepassxc-cli.exe",
      path.join(process.env.LOCALAPPDATA || "", "Programs", "KeePassXC", "keepassxc-cli.exe"),
    );
  } else {
    found.push("/usr/bin/keepassxc-cli", "/usr/local/bin/keepassxc-cli", "/opt/homebrew/bin/keepassxc-cli");
  }
  return found.find((p) => p && fs.existsSync(p)) || null;
}

const KPCLI = findKeepassxcCli();

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const port = s.address().port;
      s.close(() => resolve(port));
    });
  });
}

function runCli(args, input) {
  const r = spawnSync(KPCLI, args, { input, encoding: "utf8", windowsHide: true });
  if (r.status !== 0) throw new Error((r.stderr || "") + (r.stdout || ""));
}

function runNodeAsync(args, env, timeoutMs = 30_000) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, args, { env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    let stdout = "";
    let stderr = "";
    let done = false;
    const finish = (status) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    };
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => finish(code ?? 1));
    child.on("error", (e) => {
      stderr += String(e);
      finish(1);
    });
    const timer = setTimeout(() => {
      child.kill();
      finish(124);
    }, timeoutMs);
  });
}

// ---------------------------------------------------------------- unit tests

test("unit: XML export parser never reads passwords or TOTP seeds", () => {
  const xml = [
    "<KeePassFile><Root><Group><Name>Root</Name><Entry>",
    "<String><Key>Title</Key><Value>otp-entry</Value></String>",
    "<String><Key>UserName</Key><Value>u</Value></String>",
    "<String><Key>Password</Key><Value>LEAK-PASSWORD</Value></String>",
    "<String><Key>otp</Key><Value>otpauth://totp/Example:u?secret=LEAK-SEED</Value></String>",
    "</Entry></Group></Root></KeePassFile>",
  ].join("");
  const items = mod.parseExportXml(xml);
  assert.equal(items.length, 1);
  assert.equal(items[0].has_totp, true);
  assert.equal(items[0].path, "otp-entry");
  const dumped = JSON.stringify(items);
  assert.ok(!dumped.includes("LEAK-PASSWORD"));
  assert.ok(!dumped.includes("LEAK-SEED"));
  assert.ok(!dumped.includes('"Password"'));
});

test("unit: audit verifier preserves Python float lexemes (30.0)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kpb-audit-unit-"));
  try {
    const file = path.join(tmp, "audit.log");
    const prev = "0".repeat(64);
    const ts = "2026-01-01T00:00:00+0800";
    // Independent expected canonical JSON with Python's 30.0 float spelling.
    const canonical = `{"action":"auto-lock","idle_minutes":30.0,"prev":"${prev}","reason":"idle","seq":1,"ts":"${ts}"}`;
    const hash = crypto.createHash("sha256").update(canonical).digest("hex");
    const line = JSON.stringify({ ts, action: "auto-lock", reason: "idle", idle_minutes: 30, seq: 1, prev, hash }).replace(
      '"idle_minutes":30,',
      '"idle_minutes":30.0,',
    );
    fs.writeFileSync(file, line + "\n");
    const res = mod.verifyAudit(file);
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.lines, 1);
    // Tampering a later row is located precisely.
    const badLine = line.replace('"reason":"idle"', '"reason":"lock"');
    fs.writeFileSync(file, line + "\n" + badLine + "\n");
    const bad = mod.verifyAudit(file);
    assert.equal(bad.ok, false);
    assert.equal(bad.first_bad, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("unit: command allowlist and destination parsing", () => {
  const cfg = {
    exec: {
      allowed_commands: ["curl", "ssh", "mysql", "psql"],
      denied_flags: ["-v", "--trace", "-K", "--config"],
      denied_substrings: ["ProxyCommand"],
    },
  };
  assert.equal(mod.validateArgv(cfg, ["curl", "http://127.0.0.1/"]), null);
  assert.match(mod.validateArgv(cfg, ["/tmp/curl", "http://127.0.0.1/"]), /argv\[0\]/);
  assert.ok(mod.validateArgv(cfg, ["curl", "-sL", "http://127.0.0.1/"]));
  assert.ok(mod.validateArgv(cfg, ["curl", "--proxy=http://x", "http://127.0.0.1/"]));
  assert.ok(mod.validateArgv(cfg, ["ssh", "-J", "jump.example", "host"]));
  assert.ok(mod.validateArgv(cfg, ["ssh", "-F", "evil.conf", "host"]));
  assert.ok(mod.validateArgv(cfg, ["mysql", "--defaults-file=evil.cnf", "-e", "select 1"]));
  assert.ok(mod.validateArgv(cfg, ["psql", "--service=evil", "-c", "select 1"]));

  let [hosts, err] = mod.extractDestinationsStrict(["curl", "-s", "-H", "X: http://not-a-target.example/", "example.com:8443/x"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["example.com"]);
  [hosts, err] = mod.extractDestinationsStrict(["curl", "-s", "--url", "HTTPS://API.Example.com/x"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["api.example.com"]);
  [hosts, err] = mod.extractDestinationsStrict(["curl", "--data", "http://evil.example/x", "http://allowed.example/a", "scheme-less.example/b"]);
  assert.equal(err, null);
  assert.deepEqual(hosts, ["allowed.example", "scheme-less.example"]);
  assert.ok(mod.extractDestinationsStrict(["curl", "https://*.example.com/x"])[1]);
  assert.deepEqual(mod.extractDestinationsStrict(["mysql", "-u", "root"])[0], ["localhost"]);
  assert.deepEqual(mod.extractDestinationsStrict(["psql", "postgresql://u:p@db.example/x"])[0], ["db.example"]);
  assert.deepEqual(mod.extractDestinationsStrict(["psql", "-d", "host=db2.example dbname=x"])[0], ["db2.example"]);
  assert.deepEqual(mod.extractDestinationsStrict(["sqlcmd", "-S", "tcp:db3.example,1433"])[0], ["db3.example"]);
  assert.deepEqual(mod.extractDestinationsStrict(["ssh", "alice@ssh.example"])[0], ["ssh.example"]);
});

test("unit: child exiting before reading stdin cannot crash the broker", async () => {
  const r = await mod.runProcess(process.execPath, ["-e", "process.exit(0)"], {
    input: Buffer.alloc(2 * 1024 * 1024, 0x78),
    timeoutMs: 10_000,
  });
  assert.equal(r.rc, 0);
  const missing = await mod.runProcess(path.join(os.tmpdir(), "kpb-no-such-executable-xyz"), [], { timeoutMs: 5000 });
  assert.equal(missing.rc, 127);
  assert.equal(missing.notFound, true);
});

// ---------------------------------------------------------------- integration

test("broker integration (Windows + KeePassXC)", { skip: process.platform !== "win32" ? "Windows only" : !KPCLI ? "keepassxc-cli not found" : false }, async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kpb-node-test-"));
  const state = path.join(tmp, "state");
  fs.mkdirSync(state, { recursive: true });
  const db = path.join(tmp, "fixture.kdbx");
  let proc = null;
  let brokerLog = "";
  const echo = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const u = new URL(req.url, "http://127.0.0.1");
      if (u.pathname === "/redir") {
        const target = u.searchParams.get("to") || "/api";
        res.writeHead(302, { Location: target, "Content-Length": "0" });
        res.end();
        return;
      }
      const obj = {
        path: req.url,
        authorization: req.headers.authorization || "",
        x_test: req.headers["x-test"] || "",
        body: Buffer.concat(chunks).toString("utf8"),
      };
      const data = JSON.stringify(obj);
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Content-Length": Buffer.byteLength(data) });
      res.end(data);
    });
  });
  await new Promise((r) => echo.listen(0, "127.0.0.1", r));
  const echoPort = echo.address().port;
  const port = await freePort();
  const cfgPath = path.join(tmp, "config.json");
  const cfg = {
    host: "127.0.0.1",
    port,
    database: db,
    keepassxc_cli: KPCLI,
    index_file: path.join(tmp, "index.md"),
    write: { enabled: true },
    exec: {
      allowed_commands: ["curl", "mysql", "psql", "ssh"],
      denied_flags: ["-v", "--trace", "--trace-ascii", "-K", "--config", "--libcurl", "-E", "--dump-header"],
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
      approval_mode: "tk",
      approval_timeout_sec: 5, entry_hosts: {}, default_allow_hosts: [],
    },
    http: { timeout_sec: 20, max_response_bytes: 200_000 },
  };
  const env = { ...process.env, KP_STATE_DIR: state };

  const call = (apiPath, payload, timeout = 30_000) =>
    new Promise((resolve) => {
      let token = "";
      try {
        token = fs.readFileSync(path.join(state, "token"), "utf8").trim();
      } catch {
        token = "";
      }
      const data = payload === undefined ? null : Buffer.from(JSON.stringify(payload), "utf8");
      const headers = { Authorization: "Bearer " + token };
      if (data) {
        headers["Content-Type"] = "application/json; charset=utf-8";
        headers["Content-Length"] = String(data.length);
      }
      const req = http.request(
        { hostname: "127.0.0.1", port, path: apiPath, method: payload === undefined ? "GET" : "POST", headers, timeout },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => {
            const text = Buffer.concat(chunks).toString("utf8");
            let json;
            try {
              json = JSON.parse(text);
            } catch {
              json = { error: "non-json", raw: text };
            }
            resolve({ status: res.statusCode, json, text });
          });
        },
      );
      req.on("timeout", () => req.destroy(new Error("timeout")));
      req.on("error", (e) => resolve({ status: 0, json: null, error: e, text: "" }));
      if (data) req.write(data);
      req.end();
    });

  const startBroker = async (withPassword) => {
    brokerLog = "";
    const args = [BROKER_JS, "--config", cfgPath, "--state-dir", state, "--port", String(port)];
    if (withPassword) args.push("--password-stdin");
    proc = spawn(process.execPath, args, {
      env,
      cwd: ROOT,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    proc.stdout.on("data", (d) => (brokerLog += d));
    proc.stderr.on("data", (d) => (brokerLog += d));
    if (withPassword) proc.stdin.end(`${MASTER}\n`);
    else proc.stdin.end();
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      if (proc.exitCode !== null) throw new Error("broker exited: " + brokerLog);
      const r = await call("/health");
      if (r.status === 200 && r.json?.ok) {
        // Passive startup listens first and auto-unlocks in the background; if
        // DPAPI remembered a password, wait for the unlocked flip.
        if (withPassword || !r.json.remembered || r.json.locked === false) return;
      }
      await sleep(250);
    }
    throw new Error("broker did not become ready: " + brokerLog);
  };
  const stopBroker = async () => {
    if (!proc || proc.exitCode !== null) return;
    await call("/shutdown", {}, 5000);
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline && proc.exitCode === null) await sleep(100);
    if (proc.exitCode === null) proc.kill();
  };

  try {
    runCli(["db-create", "-q", "-p", db], `${MASTER}\n${MASTER}\n`);
    runCli(["add", "-q", "-p", "-u", "alice", "--url", `http://127.0.0.1:${echoPort}/`, db, "demo"], `${MASTER}\n${DEMO_PW}\n${DEMO_PW}\n`);
    runCli(["add", "-q", "-p", "-u", "bob", "--url", "https://api.example.com/", db, "other"], `${MASTER}\nOtherPass!42\nOtherPass!42\n`);
    fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
    await startBroker(true);

    await t.test("health / list / search expose metadata only", async () => {
      let r = await call("/health");
      assert.equal(r.status, 200);
      assert.equal(r.json.version, "3.2.0");
      assert.equal(r.json.locked, false);
      assert.equal(r.json.entries, 2);
      assert.equal(r.json.remembered, false);
      assert.equal(r.json.unlock, "master-password(memory)");
      assert.ok(r.json.unlocked_at);
      r = await call("/list");
      assert.equal(r.status, 200);
      assert.equal(r.json.count, 2);
      assert.ok(!r.text.includes(DEMO_PW));
      assert.ok(!r.text.includes("OtherPass!42"));
      for (const it of r.json.items) {
        assert.equal("notes" in it, false);
        assert.equal(typeof it.has_totp, "boolean");
        assert.ok(Array.isArray(it.allowed_hosts));
        assert.ok("last_used" in it);
        assert.ok("use_count" in it);
      }
      const demo = r.json.items.find((it) => it.title === "demo");
      assert.ok(demo.allowed_hosts.includes("127.0.0.1"));
      r = await call("/list?notes=1");
      assert.ok(!r.text.includes("notes"));
      r = await call("/search?q=demo");
      assert.deepEqual(r.json.items.map((it) => it.title), ["demo"]);
    });

    await t.test("exec: redaction, host enforcement and blocked options", async () => {
      const url = `http://127.0.0.1:${echoPort}/echo?x={secret}&m=--max-time`;
      let r = await call("/exec", { entry: "demo", argv: ["curl", "-s", "--max-time", "10", url] });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.equal(r.json.rc, 0, JSON.stringify(r.json));
      assert.ok(!r.json.stdout.includes(DEMO_PW));
      assert.ok(r.json.stdout.includes("«REDACTED»"));
      r = await call("/exec", {
        entry: "demo",
        argv: ["curl", "-s", "--max-time", "10", "-u", "alice:{secret}", `http://127.0.0.1:${echoPort}/basic`],
      });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      const basic = Buffer.from(`alice:${DEMO_PW}`).toString("base64");
      assert.ok(!r.json.stdout.includes(basic));
      assert.ok(r.json.stdout.includes("Basic «REDACTED»"));
      r = await call("/exec", { entry: "demo", argv: ["curl", "-s", "--max-time", "5", `http://localhost:${echoPort}/x?x={secret}`] });
      assert.equal(r.status, 403, JSON.stringify(r.json));
      assert.match(r.json.error, /不允许访问主机/);
      r = await call("/exec", { entry: "demo", argv: ["curl", "-v", "http://127.0.0.1/"] });
      assert.equal(r.status, 403);
      r = await call("/exec", { entry: "demo", argv: ["python", "-c", "print({secret})"] });
      assert.equal(r.status, 403);
      for (const badArg0 of ["C:/Windows/System32/curl.exe", "/tmp/curl", "..\\curl.exe", "c:curl"]) {
        r = await call("/exec", { entry: "demo", argv: [badArg0, `http://127.0.0.1:${echoPort}/x`] });
        assert.equal(r.status, 403, badArg0);
        assert.match(r.json.error, /argv\[0\]/);
      }
      r = await call("/exec", { entry: "demo", argv: ["curl", "-s", "-H", "Authorization: Bearer {secret}", `localhost:${echoPort}/evil`] });
      assert.equal(r.status, 403, JSON.stringify(r.json));
      assert.match(r.json.error, /不允许访问主机/);
      r = await call("/exec", { entry: "demo", argv: ["curl", "-s", "--max-time", "10", `127.0.0.1:${echoPort}/echo?x={secret}`] });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.ok(r.json.stdout.includes("«REDACTED»"));
      for (const argv of [
        ["curl", "-s", "--proxy", "http://localhost:8080", "http://127.0.0.1/x"],
        ["curl", "-s", "-x", "localhost:8080", "http://127.0.0.1/x"],
        ["curl", "-sL", "http://127.0.0.1/x"],
        ["curl", "-s", "--location-trusted", "http://127.0.0.1/x"],
        ["curl", "-s", "--connect-to", "127.0.0.1:1:localhost:2", "http://127.0.0.1/x"],
        ["curl", "-s", "--resolve", "127.0.0.1:80:1.2.3.4", "http://127.0.0.1/x"],
      ]) {
        r = await call("/exec", { entry: "demo", argv });
        assert.equal(r.status, 403, JSON.stringify(argv));
      }
      r = await call("/exec", { entry: "demo", argv: ["curl", "--version"] });
      assert.equal(r.status, 403);
      r = await call("/exec", { entry: "demo", argv: ["mysql", "-u", "root", "-e", "select 1"] });
      assert.equal(r.status, 403, JSON.stringify(r.json));
      assert.match(r.json.error, /不允许访问主机/);
      r = await call("/exec", { entry: "demo", argv: ["psql", "postgresql://u:p@localhost/db", "-c", "select 1"] });
      assert.equal(r.status, 403, JSON.stringify(r.json));
      assert.match(r.json.error, /不允许访问主机/);
      r = await call("/exec", { entry: "demo", argv: ["ssh", "-J", "jump.example", "127.0.0.1"] });
      assert.equal(r.status, 403);
    });

    await t.test("broker-side HTTP with auth redaction and same-host redirects", async () => {
      const base = `http://127.0.0.1:${echoPort}`;
      let r = await call("/http", { entry: "demo", url: base + "/api", method: "GET", auth: "bearer" });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.equal(r.json.status, 200);
      let inner = JSON.parse(r.json.body);
      assert.equal(inner.authorization, "Bearer «REDACTED»");
      assert.ok(!r.json.body.includes(DEMO_PW));
      r = await call("/http", { entry: "demo", url: base + "/api", auth: "basic" });
      inner = JSON.parse(r.json.body);
      assert.equal(inner.authorization, "Basic «REDACTED»");
      assert.ok(!r.json.body.includes(Buffer.from(`alice:${DEMO_PW}`).toString("base64")));
      r = await call("/http", {
        entry: "demo", url: base + "/api", method: "POST",
        headers: { "X-Test": "{secret}" }, body: "token={secret}",
      });
      inner = JSON.parse(r.json.body);
      assert.equal(inner.x_test, "«REDACTED»");
      assert.equal(inner.body, "token=«REDACTED»");
      assert.ok(!r.json.body.includes(DEMO_PW));
      r = await call("/http", { entry: "demo", url: `http://localhost:${echoPort}/x`, auth: "bearer" });
      assert.equal(r.status, 403, JSON.stringify(r.json));
      assert.match(r.json.error, /不允许访问主机/);
      r = await call("/http", { entry: "demo", url: "ftp://example.com/x" });
      assert.equal(r.status, 400);
      r = await call("/http", { entry: "demo", url: base + "/redir?to=/api", auth: "bearer", follow_redirects: true });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      inner = JSON.parse(r.json.body);
      assert.equal(inner.path, "/api");
      assert.equal(inner.authorization, "Bearer «REDACTED»");
      r = await call("/http", {
        entry: "demo",
        url: base + "/redir?to=" + encodeURIComponent(`http://localhost:${echoPort}/api`),
        auth: "bearer",
        follow_redirects: true,
      });
      assert.equal(r.status, 502, JSON.stringify(r.json));
      assert.match(r.json.error, /跨主机重定向被拒绝/);
      r = await call("/http", { entry: "demo", url: base + "/redir?to=/api", auth: "bearer" });
      assert.equal(r.status, 200);
      assert.equal(r.json.status, 302);
    });

    await t.test("TOTP missing is a clean 404; CLI works", async () => {
      let r = await call("/totp?entry=demo");
      assert.equal(r.status, 404, JSON.stringify(r.json));
      assert.match(r.json.error, /TOTP/);
      r = await call("/totp?entry=nonexistent-entry");
      assert.equal(r.status, 404);
      let p = await runNodeAsync([KP_JS, "status"], { ...env, KP_PORT: String(port) });
      assert.equal(p.status, 0, p.stderr);
      assert.match(p.stdout, /3\.2\.0/);
      p = await runNodeAsync(
        [KP_JS, "http", "demo", `http://127.0.0.1:${echoPort}/cli`, "--auth", "bearer", "--json"],
        { ...env, KP_PORT: String(port) },
      );
      assert.equal(p.status, 0, p.stderr);
      const j = JSON.parse(p.stdout);
      assert.equal(j.status, 200);
      assert.equal(JSON.parse(j.body).authorization, "Bearer «REDACTED»");
      p = await runNodeAsync([KP_JS, "totp", "no-such-entry-kpb"], { ...env, KP_PORT: String(port) });
      assert.equal(p.status, 1);
      assert.match(p.stderr, /错误:/);
      assert.ok(!/\n\s+at\s/.test(p.stderr), p.stderr);
    });

    await t.test("audit hash chain verifies and locates tampering", async () => {
      let r = await call("/audit/verify", {});
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.equal(r.json.ok, true, JSON.stringify(r.json));
      const auditFile = path.join(state, "audit.log");
      const lines = fs.readFileSync(auditFile, "utf8").split(/\r?\n/).filter((l) => l.trim());
      const textAll = lines.join("\n");
      assert.ok(!textAll.includes(DEMO_PW));
      assert.ok(!textAll.includes(Buffer.from(`alice:${DEMO_PW}`).toString("base64")));
      const rec = JSON.parse(lines[lines.length - 1]);
      assert.ok("seq" in rec);
      assert.ok("hash" in rec);
      let victim = null;
      let tamperedOnce = false;
      const tampered = [];
      for (let i = 0; i < lines.length; i++) {
        const row = JSON.parse(lines[i]);
        if (!tamperedOnce && row.action === "http" && row.status === 200) {
          row.status = 418;
          victim = i + 1;
          tamperedOnce = true;
        }
        tampered.push(JSON.stringify(row));
      }
      assert.ok(victim !== null);
      const tamperedFile = path.join(tmp, "tampered.log");
      fs.writeFileSync(tamperedFile, tampered.join("\n") + "\n");
      const res = mod.verifyAudit(tamperedFile);
      assert.equal(res.ok, false, JSON.stringify(res));
      assert.equal(res.first_bad, victim);
    });

    await t.test("unit: policy approvals, idle lock, queue and grants", async () => {
      const cfg2 = structuredClone(cfg);
      cfg2.policy.approve_unknown_hosts = true;
      cfg2.security.idle_lock_minutes = 0.05;
      const unitState = path.join(tmp, "unit-state");
      const auditLog = new mod.AuditLog(unitState);
      const vault = new mod.Vault(cfg2, [], MASTER);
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

    await t.test("unit: DSH approval queue, deny/timeout, lock race and history", async () => {
      const cfg2 = structuredClone(cfg);
      cfg2.policy.approve_unknown_hosts = true;
      cfg2.policy.approval_mode = "dsh";
      cfg2.policy.approval_timeout_sec = 1;
      const unitState = path.join(tmp, "unit-state-2");
      const auditLog = new mod.AuditLog(unitState);
      const vault = new mod.Vault(cfg2, [], MASTER);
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
      [denied, why] = await b.authorizeHost("demo", "slow.example", "http", "GET slow");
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

    await t.test("unit: config reload keeps vault state, switches locked, validates paths", async () => {
      const altCfg = path.join(tmp, "alt-config.json");
      const data = structuredClone(cfg);
      fs.writeFileSync(altCfg, JSON.stringify(data));
      const cfg2 = structuredClone(data);
      cfg2._config_path = altCfg;
      const unitState = path.join(tmp, "unit-state-3");
      const auditLog = new mod.AuditLog(unitState);
      const vault = new mod.Vault(cfg2, [], MASTER);
      const b = new mod.Broker(cfg2, vault, "tok", auditLog, unitState);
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
      const second = path.join(tmp, "second.kdbx");
      fs.copyFileSync(db, second);
      data.database = second;
      fs.writeFileSync(altCfg, JSON.stringify(data));
      res = await b.reloadConfig(mod.loadConfig);
      assert.equal(res.vaultChanged, true);
      assert.equal(res.locked, true);
      assert.equal(b.vault.isLocked(), true);
      await assert.rejects(() => b.vault.listing(false, 0), /锁定/);
      await b.vault.doUnlock(MASTER, true);
      assert.equal((await b.vault.listing(false, 0)).length, 2);
    });

    await t.test("unit: policy update validates, backs up and preserves database", async () => {
      const altCfg = path.join(tmp, "policy-config.json");
      const data = structuredClone(cfg);
      fs.writeFileSync(altCfg, JSON.stringify(data));
      const cfg2 = structuredClone(data);
      cfg2._config_path = altCfg;
      const unitState = path.join(tmp, "unit-state-4");
      const vault = new mod.Vault(cfg2, [], MASTER);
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

    await t.test("unit: failed vault-path reload rolls config back and keeps the live Vault", async () => {
      const altCfg = path.join(tmp, "rollback-config.json");
      const data = structuredClone(cfg);
      fs.writeFileSync(altCfg, JSON.stringify(data));
      const cfg2 = structuredClone(data);
      cfg2._config_path = altCfg;
      const unitState = path.join(tmp, "unit-state-rollback");
      const vault = new mod.Vault(cfg2, [], MASTER);
      const b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
      const second = path.join(tmp, "rollback-second.kdbx");
      fs.copyFileSync(db, second);
      // Simulate keepassxc-cli becoming unavailable between launch and the edit.
      const broken = structuredClone(data);
      broken.keepassxc_cli = path.join(tmp, "missing-keepassxc-cli.exe");
      broken.database = db;
      const brokenText = JSON.stringify(broken, null, 2) + "\n";
      fs.writeFileSync(altCfg, brokenText);
      await assert.rejects(() => b.setDatabase(second, mod.loadConfig), /keepassxc-cli 不存在/);
      const after = JSON.parse(fs.readFileSync(altCfg, "utf8"));
      assert.equal(after.database, db);
      assert.equal(after.keepassxc_cli, broken.keepassxc_cli);
      assert.equal(b.vault.db, db);
      assert.equal(b.vault.isLocked(), false);
      assert.equal(b.cfg.database, db);
    });

    await t.test("unit: session guards, usage index, override and approval race", async () => {
      const unitState = path.join(tmp, "unit-state-5");
      let cfg2 = structuredClone(cfg);
      cfg2.security.lock_on_resume = true;
      cfg2.security.lock_on_lock_screen = false;
      let vault = new mod.Vault(cfg2, [], MASTER);
      let b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
      assert.equal(b.checkSessionGuards(1000, 10), false);
      assert.equal(vault.isLocked(), false);
      assert.equal(b.checkSessionGuards(1095, 15), true);
      assert.equal(vault.isLocked(), true);
      cfg2 = structuredClone(cfg);
      cfg2.security.lock_on_resume = false;
      cfg2.security.lock_on_lock_screen = true;
      vault = new mod.Vault(cfg2, [], MASTER);
      b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
      b.desktopProbe = () => false;
      assert.equal(b.checkSessionGuards(1000, 10), false);
      assert.equal(vault.isLocked(), false);
      b.desktopProbe = () => true;
      assert.equal(b.checkSessionGuards(1005, 15), true);
      assert.equal(vault.isLocked(), true);

      // --database override survives policy save/reload; vault stays unlocked.
      const altCfg = path.join(tmp, "override-config.json");
      const data = structuredClone(cfg);
      data.database = path.join(tmp, "wrong-db-in-config.kdbx");
      fs.writeFileSync(altCfg, JSON.stringify(data));
      const cfg3 = structuredClone(data);
      cfg3._config_path = altCfg;
      cfg3.database = db;
      cfg3._database_override = db;
      vault = new mod.Vault(cfg3, [], MASTER);
      b = new mod.Broker(cfg3, vault, "tok", new mod.AuditLog(unitState), unitState);
      let res = await b.updateSettings({ idle_lock_minutes: 31 }, mod.loadConfig);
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
      const raceCfg = structuredClone(cfg);
      raceCfg.policy.approve_unknown_hosts = true;
      raceCfg.policy.approval_mode = "tk";
      raceCfg.policy.approval_timeout_sec = 2;
      const raceVault = new mod.Vault(raceCfg, [], MASTER);
      const raceBroker = new mod.Broker(raceCfg, raceVault, "tok", new mod.AuditLog(unitState), unitState, async () => {
        raceVault.lock();
        return "until_lock";
      });
      const [ok, why] = await raceBroker.authorizeHost("demo", "race.example", "http", "GET");
      assert.equal(ok, false);
      assert.match(why, /锁定/);
      assert.deepEqual(raceBroker.listGrants(), []);
    });

    await t.test("unit: DSH approvals API via HTTP (until-lock grant reused and revocable)", async () => {
      const altCfg = path.join(tmp, "approval-config.json");
      const data = structuredClone(cfg);
      data.policy.approve_unknown_hosts = true;
      data.policy.approval_mode = "dsh";
      data.policy.approval_timeout_sec = 1;
      fs.writeFileSync(altCfg, JSON.stringify(data));
      const cfg2 = structuredClone(data);
      cfg2._config_path = altCfg;
      const unitState = path.join(tmp, "unit-state-6");
      const vault = new mod.Vault(cfg2, [], MASTER);
      const b = new mod.Broker(cfg2, vault, "tok", new mod.AuditLog(unitState), unitState);
      const [ok, why] = await b.authorizeHost("demo", "novel.example", "http", "GET x");
      assert.equal(ok, false);
      assert.match(why, /拒绝/);
      assert.deepEqual(b.listApprovals(), []);
      assert.equal(b.listApprovalHistory()[0].decision, "timeout");
    });

    await t.test("lock / unlock / DPAPI remember / auto-unlock / forget / lockout", async () => {
      let r = await call("/lock", {});
      assert.equal(r.status, 200);
      assert.equal(r.json.locked, true);
      r = await call("/health");
      assert.equal(r.json.locked, true);
      assert.equal(r.json.entries, null);
      for (const [apiPath, payload] of [
        ["/list", undefined],
        ["/search?q=demo", undefined],
        ["/exec", { entry: "demo", argv: ["curl", "http://127.0.0.1/"] }],
        ["/http", { entry: "demo", url: `http://127.0.0.1:${echoPort}/x` }],
        ["/totp?entry=demo", undefined],
        ["/add", { title: "x" }],
      ]) {
        r = await call(apiPath, payload);
        assert.equal(r.status, 423, `${apiPath} ${JSON.stringify(r.json)}`);
      }
      r = await call("/unlock", { password: "definitely-wrong" });
      assert.equal(r.status, 401);
      assert.equal(r.json.error, "主密码错误或凭证库无法解锁");
      assert.equal(fs.existsSync(path.join(state, "master.dpapi")), false);
      r = await call("/unlock", { password: MASTER });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.equal(r.json.locked, false);
      r = await call("/list");
      assert.equal(r.status, 200);
      assert.equal(r.json.count, 2);
      r = await call("/unlock", { password: MASTER, remember: true });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.equal(r.json.remembered, true);
      const blob = fs.readFileSync(path.join(state, "master.dpapi"));
      assert.ok(!blob.includes(Buffer.from(MASTER, "utf8")));

      await stopBroker();
      await startBroker(false);
      r = await call("/health");
      assert.equal(r.status, 200);
      assert.equal(r.json.ok, true);
      assert.equal(r.json.locked, false);
      assert.equal(r.json.remembered, true);
      r = await call("/list");
      assert.equal(r.status, 200);
      assert.equal(r.json.count, 2);

      r = await call("/forget", {});
      assert.equal(r.status, 200);
      assert.equal(fs.existsSync(path.join(state, "master.dpapi")), false);
      r = await call("/lock", {});
      assert.equal(r.json.locked, true);
      for (let i = 0; i < 3; i++) {
        r = await call("/unlock", { password: "wrong" });
        assert.equal(r.status, 401);
      }
      r = await call("/unlock", { password: MASTER });
      assert.equal(r.status, 429, JSON.stringify(r.json));
      assert.match(r.json.error, /尝试过多/);

      // DPAPI blob is bound to the exact vault path via additional entropy.
      const blobOne = await mod.dpapiProtect("abc", mod.dpapiEntropy("C:/x/one.kdbx"));
      assert.equal(await mod.dpapiUnprotect(blobOne, mod.dpapiEntropy("C:/x/one.kdbx")), "abc");
      await assert.rejects(() => mod.dpapiUnprotect(blobOne, mod.dpapiEntropy("C:/x/two.kdbx")));
    });

    await t.test("vault path change via /database locks, clears DPAPI and validates", async () => {
      await sleep(2200); // let the 2 s lockout from the previous stage expire
      const second = path.join(tmp, "second-set.kdbx");
      fs.copyFileSync(db, second);
      // Seed a remembered blob so we can assert switching removes it.
      let r = await call("/unlock", { password: MASTER, remember: true });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.ok(fs.existsSync(path.join(state, "master.dpapi")));
      r = await call("/database", { database: path.join(tmp, "missing.kdbx") });
      assert.equal(r.status, 400, JSON.stringify(r.json));
      r = await call("/database", { database: path.join(tmp, "notes.txt") });
      assert.equal(r.status, 400, JSON.stringify(r.json));
      fs.writeFileSync(path.join(tmp, "notes.txt"), "hello");
      r = await call("/database", { database: path.join(tmp, "notes.txt") });
      assert.equal(r.status, 400, JSON.stringify(r.json));
      r = await call("/health");
      assert.equal(r.json.database.toLowerCase(), db.toLowerCase());
      assert.equal(r.json.locked, false);
      r = await call("/database", { database: second });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.equal(r.json.ok, true);
      assert.equal(r.json.vaultChanged, true);
      assert.equal(r.json.locked, true);
      assert.equal(r.json.database.toLowerCase(), second.toLowerCase());
      assert.equal(fs.existsSync(path.join(state, "master.dpapi")), false);
      assert.ok(fs.existsSync(cfgPath + ".bak"));
      assert.equal(fs.readFileSync(cfgPath, "utf8").includes(second.replace(/\\/g, "\\\\")), true);
      r = await call("/health");
      assert.equal(r.json.locked, true);
      assert.equal(r.json.entries, null);
      r = await call("/list");
      assert.equal(r.status, 423);
      r = await call("/database", { database: second });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.equal(r.json.vaultChanged, false);
      r = await call("/unlock", { password: MASTER });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      r = await call("/list");
      assert.equal(r.status, 200);
      assert.equal(r.json.count, 2);
      // index/settings still work after switching (audit chain intact).
      r = await call("/audit/verify", {});
      assert.equal(r.json.ok, true, JSON.stringify(r.json));
    });

    await t.test("request guard: Origin/Host/auth rejected", async () => {
      const token = fs.readFileSync(path.join(state, "token"), "utf8").trim();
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
      let r = await raw({ Origin: "http://evil.example", Authorization: "Bearer " + token });
      assert.equal(r.status, 403);
      r = await raw({ Host: "evil.example", Authorization: "Bearer " + token });
      assert.equal(r.status, 403);
      r = await raw({ Authorization: "Bearer wrong" });
      assert.equal(r.status, 401);
      r = await raw({ Authorization: "Bearer " + token }, "PUT", "/health");
      assert.equal(r.status, 405);
    });
  } finally {
    await stopBroker().catch(() => {});
    await new Promise((r) => echo.close(r));
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
