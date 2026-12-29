// src/host.ts
import Schema from "@deepseek-ai/schemastery";

// src/broker-client.ts
import fs2 from "node:fs";
import http from "node:http";
import net from "node:net";
import os2 from "node:os";
import path2 from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

// src/shared/state.ts
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
function expandVars(input) {
  let out = input;
  if (out === "~" || out.startsWith("~/") || out.startsWith("~\\")) {
    out = path.join(os.homedir(), out.slice(1));
  }
  out = out.replace(/%([^%]+)%/g, (_m, name) => process.env[name] ?? `${name}`);
  out = out.replace(/\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_m, braced, bare) => {
    const name = String(braced ?? bare);
    return process.env[name] ?? "";
  });
  return out;
}
function resolveStateDir(explicit) {
  const picked = explicit || process.env.KP_STATE_DIR;
  if (picked) return path.resolve(expandVars(picked));
  const base = process.env.LOCALAPPDATA || os.homedir();
  return path.join(base, "kp-broker");
}
function configRoot(raw, configPath) {
  const base = path.dirname(path.resolve(configPath));
  const pathsRoot = raw && typeof raw.paths_root === "string" ? raw.paths_root.trim() : "";
  if (pathsRoot) return path.resolve(base, expandVars(pathsRoot));
  if (process.env.KP_WORKSPACE_ROOT) return path.resolve(expandVars(process.env.KP_WORKSPACE_ROOT));
  return base;
}
function configPathValue(raw, key, configPath) {
  const value = raw && raw[key];
  if (typeof value !== "string" || !value.trim()) return null;
  const expanded = expandVars(value);
  const absolute = path.isAbsolute(expanded) || /^[A-Za-z]:[\\/]/.test(expanded);
  return absolute ? expanded : path.resolve(configRoot(raw, configPath), expanded);
}
function isPathLike(value) {
  if (typeof value !== "string") return false;
  const s = value.trim();
  if (!s) return false;
  return /[\\/]/.test(s) || /^~/.test(s) || /^[%$]/.test(s) || /^[A-Za-z]:/.test(s);
}
function defaultBrokerConfig() {
  return {
    host: "127.0.0.1",
    port: 18765,
    database: "~/.kp-bridge/vault.kdbx",
    keepassxc_cli: "keepassxc-cli",
    index_file: "~/.kp-bridge/index.md",
    ssh: { ssh_add: "ssh-add", ssh: "ssh", lifetime_sec: 0 },
    command_overrides: {},
    write: { enabled: true },
    exec: {
      allowed_commands: ["curl", "ssh", "mysql", "psql", "sqlcmd"],
      denied_flags: [
        "-v",
        "--verbose",
        "--trace",
        "--trace-ascii",
        "--trace-config",
        "-K",
        "--config",
        "--libcurl",
        "-E",
        "--dump-header",
        "-L",
        "--location",
        "--location-trusted",
        "-x",
        "--proxy",
        "--connect-to",
        "--resolve"
      ],
      denied_substrings: [
        "ProxyCommand",
        "LocalCommand",
        "PermitLocalCommand",
        "KnownHostsCommand",
        "IdentityAgent"
      ],
      timeout_sec: 60
    },
    security: {
      idle_lock_minutes: 30,
      // "standard": idle / lock-screen / resume auto-lock as configured below.
      // "dsh_session": unlocked until manual lock, vault switch, or DSH exits
      // (the broker's lifetime is owned by the DSH host process).
      lock_mode: "standard",
      auto_unlock: true,
      require_hello: false,
      lock_on_lock_screen: true,
      lock_on_resume: true,
      unlock_max_attempts: 5,
      unlock_lockout_sec: 60,
      // Internal integration endpoint POST /secret (loopback + bearer token +
      // unlocked vault). Set false to disable password release to trusted
      // local consumers such as jdbc-mcp-guard; the six model tools never
      // return passwords either way. Release is additionally limited to the
      // exact entry names/paths listed in secret_release_entries (empty list
      // = deny every entry: explicit per-entry opt-in).
      allow_secret_release: true,
      secret_release_entries: []
    },
    policy: {
      host_enforcement: "enforce",
      approve_unknown_hosts: true,
      approval_mode: "dsh",
      approval_timeout_sec: 45,
      entry_hosts: {},
      default_allow_hosts: []
    },
    http: { timeout_sec: 60, max_response_bytes: 2e6 }
  };
}
function safeWriteJson(file, data, mode = 384) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { encoding: "utf8", mode });
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    try {
      fs.unlinkSync(tmp);
    } catch {
    }
    throw e;
  }
}
function resolveConfig(options = {}) {
  const stateDir = resolveStateDir(options.stateDir);
  const explicit = options.explicitConfig || process.env.KP_BROKER_CONFIG;
  let configPath;
  let migrated = false;
  let created = false;
  if (explicit) {
    configPath = path.resolve(expandVars(explicit));
    if (!fs.existsSync(configPath)) throw new Error(`\u914D\u7F6E\u6587\u4EF6\u4E0D\u5B58\u5728\uFF1A${configPath}`);
  } else {
    configPath = path.join(stateDir, "config.json");
    if (!fs.existsSync(configPath)) {
      const legacyCandidates = [];
      if (options.packageRoot) {
        legacyCandidates.push(path.join(options.packageRoot, "broker", "config.json"));
        legacyCandidates.push(...discoverLegacyPackageConfigs(options.packageRoot));
      }
      for (const dir of options.legacyDirs || []) {
        if (typeof dir === "string" && dir.trim()) {
          legacyCandidates.push(path.join(path.resolve(expandVars(dir.trim())), "config.json"));
        }
      }
      if (process.env.KP_BROKER_DIR) legacyCandidates.push(path.join(expandVars(process.env.KP_BROKER_DIR), "config.json"));
      const legacy = legacyCandidates.find((p) => {
        try {
          return fs.statSync(p).isFile();
        } catch {
          return false;
        }
      });
      if (legacy) {
        fs.mkdirSync(stateDir, { recursive: true });
        migrateLegacyConfigFile(legacy, configPath);
        migrated = true;
      } else {
        safeWriteJson(configPath, defaultBrokerConfig());
        created = true;
      }
    }
  }
  return { configPath, stateDir, migrated, created };
}
function discoverLegacyPackageConfigs(packageRoot) {
  const found = [];
  const seen = /* @__PURE__ */ new Set();
  const consider = (file) => {
    const abs = path.resolve(file);
    if (seen.has(abs)) return;
    seen.add(abs);
    try {
      const st = fs.statSync(abs);
      if (st.isFile()) found.push({ file: abs, mtime: st.mtimeMs });
    } catch {
    }
  };
  const scanPnpm = (pnpmDir) => {
    try {
      for (const name of fs.readdirSync(pnpmDir)) {
        if (!/^dsh-credential-bridge@/i.test(name)) continue;
        consider(path.join(pnpmDir, name, "node_modules", "dsh-credential-bridge", "broker", "config.json"));
      }
    } catch {
    }
  };
  let dir = path.resolve(packageRoot);
  for (let depth = 0; depth < 8; depth++) {
    if (path.basename(dir) === ".pnpm") scanPnpm(dir);
    try {
      const nm = path.join(dir, "node_modules");
      consider(path.join(nm, "dsh-credential-bridge", "broker", "config.json"));
      const pnpmDir = path.join(nm, ".pnpm");
      if (fs.existsSync(pnpmDir)) scanPnpm(pnpmDir);
    } catch {
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return found.sort((a, b) => b.mtime - a.mtime).map((x) => x.file);
}
function migrateLegacyConfigFile(legacyFile, targetFile) {
  let raw;
  try {
    raw = JSON.parse(fs.readFileSync(legacyFile, "utf8"));
  } catch {
    fs.copyFileSync(legacyFile, targetFile);
    try {
      fs.chmodSync(targetFile, 384);
    } catch {
    }
    return;
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    safeWriteJson(targetFile, raw);
    return;
  }
  for (const key of ["database", "index_file"]) {
    const resolved = configPathValue(raw, key, legacyFile);
    if (resolved) raw[key] = resolved;
  }
  const cli = raw.keepassxc_cli;
  if (typeof cli === "string" && isPathLike(cli)) {
    const resolved = configPathValue(raw, "keepassxc_cli", legacyFile);
    if (resolved) raw.keepassxc_cli = resolved;
  }
  delete raw.paths_root;
  safeWriteJson(targetFile, raw);
  try {
    fs.chmodSync(targetFile, 384);
  } catch {
  }
}
function readJsonFile(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}
function atomicWriteConfig(file, data) {
  try {
    if (fs.existsSync(file)) fs.copyFileSync(file, `${file}.bak`);
  } catch {
  }
  safeWriteJson(file, data);
}
function normalizeVaultPath(raw, baseDir) {
  const input = String(raw ?? "").trim();
  if (!input) throw new Error("\u8BF7\u586B\u5199\u51ED\u8BC1\u5E93\u6587\u4EF6\u8DEF\u5F84");
  const expanded = expandVars(input);
  let abs;
  if (!path.isAbsolute(expanded)) {
    if (!baseDir) throw new Error("\u51ED\u8BC1\u5E93\u8BF7\u586B\u5199\u7EDD\u5BF9\u8DEF\u5F84\uFF08\u4F8B\u5982 E:\\\u4FDD\u9669\u7BB1\\\u5BC6\u7801.kdbx\uFF09");
    abs = path.resolve(baseDir, expanded);
  } else {
    abs = path.resolve(expanded);
  }
  return abs;
}
function validateVaultPath(raw, baseDir) {
  const abs = normalizeVaultPath(raw, baseDir);
  const ext = path.extname(abs).toLowerCase();
  if (ext !== ".kdbx" && ext !== ".kdb4") {
    throw new Error("\u8BF7\u9009\u62E9 KeePassXC \u51ED\u8BC1\u5E93\u6587\u4EF6\uFF08.kdbx / .kdb4\uFF09");
  }
  let st;
  try {
    st = fs.statSync(abs);
  } catch {
    throw new Error(`\u627E\u4E0D\u5230\u51ED\u8BC1\u5E93\u6587\u4EF6\uFF1A${abs}`);
  }
  if (!st.isFile()) throw new Error(`\u4E0D\u662F\u6587\u4EF6\uFF1A${abs}`);
  if (st.size <= 0) throw new Error(`\u51ED\u8BC1\u5E93\u6587\u4EF6\u4E3A\u7A7A\uFF1A${abs}`);
  return abs;
}

// src/broker-client.ts
var PACKAGE_ROOT = (() => {
  try {
    return path2.resolve(path2.dirname(fileURLToPath(import.meta.url)), "..");
  } catch {
    return process.cwd();
  }
})();
var BROKER_ENGINE_VERSION = "3.2.0";
function retireLegacyAutostart() {
  if (process.platform !== "win32") return false;
  try {
    const appData = process.env.APPDATA || path2.join(os2.homedir(), "AppData", "Roaming");
    const lnk = path2.join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "KP-Broker.lnk");
    if (!fs2.existsSync(lnk)) return false;
    fs2.unlinkSync(lnk);
    return true;
  } catch {
    return false;
  }
}
var MANAGED_STATE_KEY = /* @__PURE__ */ Symbol.for("dsh-credential-bridge.managed-broker-state.v1");
function managedBrokerState() {
  const g = globalThis;
  if (!g[MANAGED_STATE_KEY]) g[MANAGED_STATE_KEY] = { children: /* @__PURE__ */ new Map(), starts: /* @__PURE__ */ new Map() };
  return g[MANAGED_STATE_KEY];
}
function resolvePaths(cfg = {}) {
  const stateDir = resolveStateDir(cfg.stateDir);
  const brokerScript = path2.join(PACKAGE_ROOT, "lib", "broker.js");
  try {
    const resolved = resolveConfig({
      explicitConfig: cfg.brokerConfig,
      stateDir: cfg.stateDir,
      packageRoot: PACKAGE_ROOT,
      legacyDirs: cfg.brokerDir ? [cfg.brokerDir] : []
    });
    migrateLegacyPluginDatabase(cfg, resolved.configPath, resolved.stateDir);
    return { configPath: resolved.configPath, stateDir: resolved.stateDir, brokerScript };
  } catch (e) {
    const explicit = cfg.brokerConfig || process.env.KP_BROKER_CONFIG;
    const configPath = explicit ? path2.resolve(expandVars(explicit)) : path2.join(stateDir, "config.json");
    return { configPath, stateDir, brokerScript, configError: String(e?.message || e) };
  }
}
function migrateLegacyPluginDatabase(cfg, configPath, stateDir) {
  if (typeof cfg.database !== "string" || !cfg.database.trim()) return;
  const marker = path2.join(stateDir, "legacy-plugin-database.migrated");
  if (fs2.existsSync(marker)) return;
  const raw = readJsonFile2(configPath);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return;
  try {
    const base = cfg.brokerDir ? path2.resolve(expandVars(cfg.brokerDir)) : path2.dirname(configPath);
    const next = normalizeVaultPath(cfg.database, base);
    if (raw.database !== next) {
      raw.database = next;
      atomicWriteConfig(configPath, raw);
    }
    fs2.mkdirSync(stateDir, { recursive: true });
    fs2.writeFileSync(marker, (/* @__PURE__ */ new Date()).toISOString() + "\n", "utf8");
  } catch {
  }
}
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
function portListening(host, port, timeoutMs = 500) {
  return new Promise((resolve) => {
    let done = false;
    const socket = net.connect({ host, port });
    const finish = (value) => {
      if (done) return;
      done = true;
      try {
        socket.destroy();
      } catch {
      }
      resolve(value);
    };
    socket.setTimeout(timeoutMs, () => finish(true));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}
function readJsonFile2(file) {
  return readJsonFile(file);
}
function fileStat(file) {
  try {
    const st = fs2.statSync(file);
    return { exists: st.isFile(), mtime: st.mtimeMs, size: st.size };
  } catch {
    return { exists: false };
  }
}
function policyFromRaw(raw) {
  const pol = raw?.policy && typeof raw.policy === "object" ? raw.policy : {};
  const sec = raw?.security && typeof raw.security === "object" ? raw.security : {};
  const rawEntryHosts = pol.entry_hosts && typeof pol.entry_hosts === "object" ? pol.entry_hosts : {};
  const entryHosts = {};
  for (const [k, v] of Object.entries(rawEntryHosts)) {
    if (Array.isArray(v)) entryHosts[k] = v.map((x) => String(x));
  }
  return {
    hostEnforcement: pol.host_enforcement === "enforce" ? "enforce" : "off",
    approveUnknownHosts: pol.approve_unknown_hosts === true,
    approvalMode: pol.approval_mode === "dsh" ? "dsh" : "tk",
    approvalTimeoutSec: Number(pol.approval_timeout_sec) || 45,
    idleLockMinutes: Number(sec.idle_lock_minutes ?? pol.idle_lock_minutes) || 0,
    entryHosts,
    defaultAllowHosts: Array.isArray(pol.default_allow_hosts) ? pol.default_allow_hosts.map(String) : [],
    lockOnLockScreen: sec.lock_on_lock_screen === true,
    lockOnResume: sec.lock_on_resume === true,
    autoUnlock: sec.auto_unlock !== false,
    requireHello: sec.require_hello === true,
    lockMode: sec.lock_mode === "dsh_session" ? "dsh_session" : "standard"
  };
}
function policyFromBroker(raw) {
  const p = raw?.policy && typeof raw.policy === "object" ? raw.policy : {};
  const s = raw?.security && typeof raw.security === "object" ? raw.security : {};
  return {
    hostEnforcement: p.host_enforcement === "enforce" || p.hostEnforcement === "enforce" ? "enforce" : "off",
    approveUnknownHosts: p.approve_unknown_hosts === true || p.approveUnknownHosts === true,
    approvalMode: p.approval_mode === "dsh" || p.approvalMode === "dsh" ? "dsh" : "tk",
    approvalTimeoutSec: Number(p.approval_timeout_sec ?? p.approvalTimeoutSec) || 45,
    idleLockMinutes: Number(s.idle_lock_minutes ?? s.idleLockMinutes ?? p.idleLockMinutes) || 0,
    entryHosts: p.entry_hosts && typeof p.entry_hosts === "object" ? p.entry_hosts : p.entryHosts || {},
    defaultAllowHosts: Array.isArray(p.default_allow_hosts) ? p.default_allow_hosts : Array.isArray(p.defaultAllowHosts) ? p.defaultAllowHosts : [],
    lockOnLockScreen: s.lock_on_lock_screen === true || s.lockOnLockScreen === true,
    lockOnResume: s.lock_on_resume === true || s.lockOnResume === true,
    autoUnlock: s.auto_unlock !== false && s.autoUnlock !== false,
    requireHello: s.require_hello === true || s.requireHello === true,
    lockMode: s.lock_mode === "dsh_session" || s.lockMode === "dsh_session" ? "dsh_session" : "standard"
  };
}
var BrokerClient = class {
  constructor(cfg = {}, options = {}) {
    this.cfg = cfg;
    this.options = options;
  }
  cfg;
  options;
  paths() {
    return resolvePaths(this.cfg);
  }
  address() {
    let host = "127.0.0.1";
    let port = 18765;
    const raw = readJsonFile2(this.paths().configPath);
    if (raw && typeof raw === "object") {
      if (typeof raw.host === "string" && raw.host) host = raw.host;
      if (Number(raw.port)) port = Number(raw.port);
    }
    if (Number(this.cfg.port)) port = Number(this.cfg.port);
    if (process.env.KP_HOST) host = process.env.KP_HOST;
    if (process.env.KP_PORT) port = Number(process.env.KP_PORT) || port;
    return { host, port };
  }
  token() {
    try {
      const t = fs2.readFileSync(path2.join(this.paths().stateDir, "token"), "utf8").trim();
      return t || null;
    } catch {
      return null;
    }
  }
  async call(method, apiPath, body, timeoutMs = 3e4, signal) {
    const { host, port } = this.address();
    const token = this.token();
    if (!token) {
      return { status: 0, json: null, offline: true, error: "broker \u5C1A\u672A\u542F\u52A8\uFF08\u627E\u4E0D\u5230 token \u6587\u4EF6\uFF09" };
    }
    if (signal?.aborted) {
      return { status: 0, json: null, aborted: true, error: "\u8BF7\u6C42\u5DF2\u53D6\u6D88" };
    }
    const payload = body === void 0 ? void 0 : Buffer.from(JSON.stringify(body), "utf8");
    return await new Promise((resolve) => {
      let settled = false;
      let onAbort;
      const finish = (r) => {
        if (!settled) {
          settled = true;
          if (onAbort) signal?.removeEventListener("abort", onAbort);
          resolve(r);
        }
      };
      const headers = { Authorization: "Bearer " + token };
      if (payload) {
        headers["Content-Type"] = "application/json; charset=utf-8";
        headers["Content-Length"] = String(payload.length);
      }
      const req = http.request({ host, port, path: apiPath, method, headers }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        const incomplete = (error) => finish({ status: 0, json: null, error });
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = text ? JSON.parse(text) : {};
          } catch {
            json = { error: text.slice(0, 500) };
          }
          const status = res.statusCode || 0;
          if (status >= 200 && status < 300) {
            finish({ status, json });
          } else {
            const error = typeof json?.error === "string" ? json.error : `broker HTTP ${status}`;
            finish({ status, json, error });
          }
        });
        res.on("aborted", () => incomplete("broker \u54CD\u5E94\u88AB\u4E2D\u6B62\uFF08\u8FDE\u63A5\u63D0\u524D\u5173\u95ED\uFF09"));
        res.on("error", (e) => incomplete("broker \u54CD\u5E94\u4E2D\u65AD\uFF1A" + String(e?.message || e)));
        res.on("close", () => {
          if (!res.complete) incomplete("broker \u54CD\u5E94\u4E0D\u5B8C\u6574\uFF08\u8FDE\u63A5\u63D0\u524D\u5173\u95ED\uFF09");
        });
      });
      onAbort = () => {
        try {
          req.destroy(Object.assign(new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88"), { name: "AbortError" }));
        } catch {
        }
        finish({ status: 0, json: null, aborted: true, error: "\u8BF7\u6C42\u5DF2\u53D6\u6D88" });
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) onAbort();
      req.setTimeout(timeoutMs, () => req.destroy(new Error("broker \u8BF7\u6C42\u8D85\u65F6")));
      req.on("error", (e) => {
        const refused = e?.code === "ECONNREFUSED" || e?.code === "ECONNRESET";
        finish({
          status: 0,
          json: null,
          offline: refused,
          error: refused ? "broker \u672A\u8FD0\u884C\uFF08\u8FDE\u63A5\u88AB\u62D2\u7EDD\uFF09" : String(e?.message || e)
        });
      });
      if (payload) req.write(payload);
      req.end();
    });
  }
  async health(signal) {
    return await this.call("GET", "/health", void 0, 5e3, signal);
  }
  configPolicy() {
    return policyFromRaw(readJsonFile2(this.paths().configPath));
  }
  configDatabase(raw, p) {
    return configPathValue(raw, "database", p.configPath);
  }
  /** What the panel shows: broker health + live policy + pending approvals. */
  async status(signal) {
    const r = await this.health(signal);
    const online = r.status === 200 && r.json?.ok === true;
    const p = this.paths();
    let policy = this.configPolicy();
    let grants = [];
    let pendingApprovals = 0;
    if (online) {
      const [pr, ap] = await Promise.all([
        this.call("GET", "/policy", void 0, 4e3, signal),
        this.call("GET", "/approvals", void 0, 4e3, signal)
      ]);
      if (pr.status === 200 && pr.json?.ok) {
        policy = policyFromBroker(pr.json);
        if (Array.isArray(pr.json.grants)) grants = pr.json.grants;
      }
      if (ap.status === 200 && ap.json && Array.isArray(ap.json.items)) {
        pendingApprovals = ap.json.items.length;
        if (Array.isArray(ap.json.grants)) grants = ap.json.grants;
      }
    }
    const serviceDatabase = this.configDatabase(readJsonFile2(p.configPath), p);
    return {
      ok: true,
      online,
      aborted: r.aborted === true,
      health: online ? r.json : null,
      error: online ? void 0 : r.error || "broker \u672A\u8FD0\u884C",
      policy,
      grants,
      pendingApprovals,
      service: {
        engine: "node",
        engineReady: fs2.existsSync(p.brokerScript),
        needsRestart: online && r.json?.version !== BROKER_ENGINE_VERSION,
        configExists: fs2.existsSync(p.configPath) && !p.configError,
        configError: p.configError,
        stateDir: p.stateDir,
        tokenExists: !!this.token(),
        database: serviceDatabase,
        databaseExists: serviceDatabase ? fs2.existsSync(serviceDatabase) : false
      }
    };
  }
  async entries(query = "", limit = 500) {
    const q = query.trim();
    const apiPath = q ? "/search?q=" + encodeURIComponent(q) : "/list";
    const r = await this.call("GET", apiPath, void 0, 3e4);
    if (r.status === 200 && Array.isArray(r.json?.items) && r.json.items.length > limit) {
      r.json = { ...r.json, items: r.json.items.slice(0, limit), truncated: true };
    }
    return r;
  }
  async savePolicy(patch) {
    return await this.call("POST", "/policy", patch, 15e3);
  }
  async approvals() {
    return await this.call("GET", "/approvals", void 0, 1e4);
  }
  async revokeGrant(entry, host, action) {
    return await this.call("POST", "/grants/revoke", { entry, host, action: action || "" }, 1e4);
  }
  /** Facts for the self-check drawer; never includes tokens, passwords or keys. */
  async diagnostics() {
    const p = this.paths();
    const h = await this.health();
    const online = h.status === 200 && h.json?.ok === true;
    const raw = readJsonFile2(p.configPath);
    const token = fileStat(path2.join(p.stateDir, "token"));
    const master = fileStat(path2.join(p.stateDir, "master.dpapi"));
    const database = online && typeof h.json?.database === "string" && h.json.database || this.configDatabase(raw, p);
    let audit = null;
    if (online && token.exists) {
      const ar = await this.call("POST", "/audit/verify", {}, 3e4);
      audit = ar.status === 200 ? ar.json : { ok: false, error: ar.error || `HTTP ${ar.status}` };
    }
    return {
      ok: true,
      online,
      health: online ? h.json : null,
      error: online ? void 0 : h.error || "broker \u672A\u8FD0\u884C",
      paths: {
        configPath: p.configPath,
        configExists: fs2.existsSync(p.configPath) && !p.configError,
        stateDir: p.stateDir,
        tokenExists: token.exists,
        tokenMtime: token.mtime || null,
        masterDpapiExists: master.exists,
        masterDpapiMtime: master.mtime || null,
        database,
        databaseExists: database ? fs2.existsSync(database) : false
      },
      port: this.address().port,
      audit
    };
  }
  /**
   * Change the KeePassXC vault file path. Online: the broker validates, writes
   * config.json atomically (with .bak), rebuilds locked and drops the old
   * DPAPI binding. Offline: the host writes the config so the next start uses
   * the new path. The master password is never involved or exposed here.
   */
  async setDatabase(rawPath) {
    const p = this.paths();
    if (p.configError) return { ok: false, error: p.configError };
    const label = String(rawPath ?? "").trim();
    if (!label) return { ok: false, error: "\u8BF7\u586B\u5199\u51ED\u8BC1\u5E93\u6587\u4EF6\u8DEF\u5F84" };
    if (!fs2.existsSync(p.brokerScript)) return { ok: false, error: "\u5185\u7F6E broker \u6587\u4EF6\u7F3A\u5931\uFF0C\u8BF7\u91CD\u65B0\u5B89\u88C5\u63D2\u4EF6" };
    const r = await this.call("POST", "/database", { database: label }, 15e3);
    if (r.status === 200 && r.json?.ok) return { ok: true, ...r.json };
    if (!r.offline) {
      if (r.status === 404) {
        return {
          ok: false,
          error: "\u5F53\u524D\u8FD0\u884C\u7684 broker \u7248\u672C\u8F83\u65E7\uFF0C\u8FD8\u4E0D\u652F\u6301\u5728\u9762\u677F\u91CC\u5207\u6362\u51ED\u8BC1\u5E93\u3002\u8BF7\u5230\u300C\u81EA\u68C0\u300D\u70B9\u300C\u91CD\u542F broker\u300D\u5347\u7EA7\u5230\u5185\u7F6E Node \u5F15\u64CE\u540E\u518D\u8BD5\u3002"
        };
      }
      return { ok: false, error: r.error || "\u5207\u6362\u51ED\u8BC1\u5E93\u5931\u8D25" };
    }
    const { host, port } = this.address();
    if (await portListening(host, port, 500)) {
      return {
        ok: false,
        error: "\u68C0\u6D4B\u5230 broker \u7AEF\u53E3\u4ECD\u5728\u76D1\u542C\uFF0C\u4F46\u5F53\u524D\u627E\u4E0D\u5230\u5339\u914D\u7684\u672C\u673A token\u3002\u8BF7\u5148\u91CD\u542F\u6216\u505C\u6B62 broker\uFF0C\u518D\u5207\u6362\u51ED\u8BC1\u5E93\u8DEF\u5F84\u3002"
      };
    }
    let next;
    const raw = readJsonFile2(p.configPath);
    try {
      next = validateVaultPath(label, configRoot(raw, p.configPath));
    } catch (e) {
      return { ok: false, error: String(e?.message || e) };
    }
    try {
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ok: false, error: "\u914D\u7F6E\u6587\u4EF6\u65E0\u6CD5\u8BFB\u53D6" };
      raw.database = next;
      atomicWriteConfig(p.configPath, raw);
      const masterFile = path2.join(p.stateDir, "master.dpapi");
      try {
        if (fs2.existsSync(masterFile)) fs2.unlinkSync(masterFile);
      } catch {
      }
    } catch (e) {
      return { ok: false, error: `\u4FDD\u5B58\u914D\u7F6E\u5931\u8D25\uFF1A${String(e?.message || e)}` };
    }
    return {
      ok: true,
      applied: false,
      restartRequired: true,
      vaultChanged: true,
      locked: true,
      database: next,
      remembered: false
    };
  }
  /**
   * Node runtimes that can execute the bundled broker. Inside the Electron
   * host, process.execPath + ELECTRON_RUN_AS_NODE is tried first; a PATH node
   * is the portable fallback if the host disabled that fuse.
   */
  nodeRuntimeCandidates() {
    const out = [];
    const seen = /* @__PURE__ */ new Set();
    const add = (command, extraEnv) => {
      if (!command) return;
      const key = command.toLowerCase() + "|" + JSON.stringify(extraEnv);
      if (seen.has(key)) return;
      if (path2.isAbsolute(command) && !fs2.existsSync(command)) return;
      seen.add(key);
      out.push({ command, env: { ...process.env, ...extraEnv } });
    };
    const isElectron = Boolean(process.versions.electron);
    add(process.execPath, isElectron ? { ELECTRON_RUN_AS_NODE: "1" } : {});
    if (process.platform === "win32") {
      try {
        const text = execFileSync("where.exe", ["node.exe"], { encoding: "utf8", timeout: 2500, windowsHide: true });
        for (const line of text.split(/\r?\n/)) {
          const value = line.trim();
          if (value && !/windowsapps/i.test(value) && fs2.existsSync(value)) add(value, {});
        }
      } catch {
      }
    } else {
      for (const p of ["/usr/local/bin/node", "/usr/bin/node", "/opt/homebrew/bin/node"]) add(p, {});
      try {
        const text = execFileSync("which", ["node"], { encoding: "utf8", timeout: 2e3 });
        const value = text.trim();
        if (value && fs2.existsSync(value)) add(value, {});
      } catch {
      }
    }
    return out;
  }
  managedKey() {
    const p = this.paths();
    const { host, port } = this.address();
    return `${p.stateDir.toLowerCase()}|${host}|${port}`;
  }
  /**
   * Stop a standalone / older broker so a DSH-owned one can take the port.
   * Never kills a broker owned by a different live DSH process.
   */
  async stopExistingForManaged() {
    await this.call("POST", "/shutdown", {}, 5e3);
    const deadline = Date.now() + 8e3;
    while (Date.now() < deadline) {
      await sleep(250);
      const h = await this.health();
      if (!(h.status === 200 && h.json?.ok === true)) return null;
    }
    return "\u68C0\u6D4B\u5230\u65E7 broker \u8FDB\u7A0B\u4ECD\u5728\u8FD0\u884C\uFF0C\u672A\u80FD\u81EA\u52A8\u5207\u6362\u4E3A\u968F DSH \u542F\u505C\uFF1B\u8BF7\u5148\u505C\u6B62\u65E7 broker \u540E\u91CD\u8BD5\u3002";
  }
  /**
   * Spawn the bundled Node broker and wait until /health answers. Never unlocks.
   * With `managedByDsh`, the broker is a non-detached child holding an IPC
   * channel: it exits by itself when the DSH host process goes away. A second
   * call in the same DSH process adopts the live broker instead of respawning.
   */
  async startBroker() {
    if (this.options.managedByDsh === true) {
      const st = managedBrokerState();
      const key = this.managedKey();
      const pending = st.starts.get(key);
      if (pending) return await pending;
      const run = this.startBrokerNow();
      st.starts.set(key, run);
      try {
        return await run;
      } finally {
        if (st.starts.get(key) === run) st.starts.delete(key);
      }
    }
    return await this.startBrokerNow();
  }
  async startBrokerNow() {
    const p = this.paths();
    const managed = this.options.managedByDsh === true;
    if (p.configError) return { ok: false, online: false, error: p.configError };
    if (!fs2.existsSync(p.brokerScript)) {
      return { ok: false, online: false, error: "\u5185\u7F6E broker \u6587\u4EF6\u7F3A\u5931\uFF0C\u8BF7\u91CD\u65B0\u5B89\u88C5\u63D2\u4EF6" };
    }
    const existing = await this.health();
    if (existing.status === 200 && existing.json?.ok === true) {
      if (!managed) {
        if (existing.json.version === BROKER_ENGINE_VERSION) {
          return { ok: true, online: true, locked: existing.json.locked === true };
        }
        return {
          ok: false,
          online: true,
          error: `\u68C0\u6D4B\u5230\u65E7\u7248 broker \u4ECD\u5728\u8FD0\u884C\uFF08v${existing.json.version || "?"}\uFF09\u3002\u8BF7\u5230\u300C\u81EA\u68C0\u300D\u70B9\u300C\u91CD\u542F broker\u300D\u5207\u6362\u5230\u5185\u7F6E Node \u5F15\u64CE\u3002`
        };
      }
      const isManaged = existing.json.managed === true;
      const ownerPid = typeof existing.json.owner_pid === "number" ? existing.json.owner_pid : null;
      if (isManaged && ownerPid !== null && ownerPid !== process.pid) {
        return {
          ok: false,
          online: true,
          error: `\u51ED\u8BC1\u6865\u6B63\u7531\u53E6\u4E00\u4E2A DSH \u8FDB\u7A0B\uFF08PID ${ownerPid}\uFF09\u6258\u7BA1\uFF1B\u672C\u8FDB\u7A0B\u4E0D\u4F1A\u62A2\u5360\u5B83\u3002\u8BF7\u5173\u95ED\u53E6\u4E00\u4E2A DSH \u540E\u91CD\u8BD5\u3002`
        };
      }
      if (existing.json.version === BROKER_ENGINE_VERSION && isManaged && ownerPid === process.pid) {
        return { ok: true, online: true, locked: existing.json.locked === true };
      }
      const failed = await this.stopExistingForManaged();
      if (failed) return { ok: false, online: true, error: failed };
    }
    const runtimes = this.nodeRuntimeCandidates();
    if (!runtimes.length) {
      return { ok: false, online: false, error: "\u627E\u4E0D\u5230\u53EF\u8FD0\u884C\u5185\u7F6E broker \u7684 Node \u8FD0\u884C\u65F6" };
    }
    const { port } = this.address();
    const args = [
      p.brokerScript,
      "--config",
      p.configPath,
      "--state-dir",
      p.stateDir,
      "--port",
      String(port)
    ];
    const overallDeadline = Date.now() + 16e3;
    let lastErr = "";
    for (let idx = 0; idx < runtimes.length; idx++) {
      const rt = runtimes[idx];
      const isLast = idx === runtimes.length - 1;
      let logFd = null;
      let child = null;
      let spawnErr;
      try {
        fs2.mkdirSync(p.stateDir, { recursive: true });
        logFd = fs2.openSync(path2.join(p.stateDir, "broker.log"), "a");
        child = spawn(rt.command, args, {
          cwd: PACKAGE_ROOT,
          detached: !managed,
          stdio: managed ? ["ignore", logFd, logFd, "ipc"] : ["ignore", logFd, logFd],
          windowsHide: true,
          env: {
            ...rt.env,
            KP_STATE_DIR: p.stateDir,
            ...managed ? { KP_DSH_OWNED: "1", KP_OWNER_PID: String(process.pid) } : {}
          }
        });
        child.on("error", (e) => {
          spawnErr = String(e?.message || e);
        });
      } catch (e) {
        lastErr = `\u65E0\u6CD5\u542F\u52A8\u5185\u7F6E broker\uFF08${rt.command}\uFF09\uFF1A${String(e?.message || e)}`;
        continue;
      } finally {
        if (logFd !== null) {
          try {
            fs2.closeSync(logFd);
          } catch {
          }
        }
      }
      let exited = false;
      let exitCode = null;
      child.once("exit", (c) => {
        exited = true;
        exitCode = c;
      });
      const attemptDeadline = isLast ? overallDeadline : Math.min(overallDeadline, Date.now() + 6e3);
      while (Date.now() < attemptDeadline) {
        await sleep(350);
        if (spawnErr) break;
        if (exited) break;
        const h = await this.health();
        if (h.status === 200 && h.json?.ok === true) {
          if (managed) {
            if (h.json.managed !== true || h.json.owner_pid !== process.pid) continue;
            const key = this.managedKey();
            const children = managedBrokerState().children;
            children.set(key, child);
            child.once("exit", () => {
              if (children.get(key) === child) children.delete(key);
            });
            try {
              child.unref();
              child.channel?.unref?.();
            } catch {
            }
          } else {
            child.unref();
          }
          return { ok: true, online: true, locked: h.json.locked === true };
        }
      }
      if (spawnErr) lastErr = `\u65E0\u6CD5\u542F\u52A8\u5185\u7F6E broker\uFF08${rt.command}\uFF09\uFF1A${spawnErr}`;
      else if (exited) lastErr = `\u5185\u7F6E broker \u8FD0\u884C\u65F6\u9000\u51FA\uFF08${rt.command}\uFF0Ccode=${exitCode}\uFF09`;
      else lastErr = `\u5185\u7F6E broker \u5728\u8BE5\u8FD0\u884C\u65F6\u4E0B\u672A\u5C31\u7EEA\uFF08${rt.command}\uFF09`;
      if (!exited) {
        try {
          child.kill();
        } catch {
        }
      }
      if (Date.now() >= overallDeadline) break;
    }
    return {
      ok: false,
      online: false,
      error: `broker \u542F\u52A8\u5931\u8D25\uFF1A${lastErr || "\u8D85\u65F6"}\uFF08\u67E5\u770B ${path2.join(p.stateDir, "broker.log")}\uFF09`
    };
  }
  /** Gracefully stop the broker via /shutdown and start it again. */
  async restartBroker() {
    const h = await this.health();
    if (this.options.managedByDsh === true && h.status === 200 && h.json?.ok === true && h.json?.managed === true && typeof h.json?.owner_pid === "number" && h.json.owner_pid !== process.pid) {
      return {
        ok: false,
        online: true,
        error: `\u51ED\u8BC1\u6865\u6B63\u7531\u53E6\u4E00\u4E2A DSH \u8FDB\u7A0B\uFF08PID ${h.json.owner_pid}\uFF09\u6258\u7BA1\uFF1B\u672C\u8FDB\u7A0B\u4E0D\u4F1A\u91CD\u542F\u5B83\u3002\u8BF7\u5173\u95ED\u53E6\u4E00\u4E2A DSH \u540E\u91CD\u8BD5\u3002`
      };
    }
    if (h.status === 200 && h.json?.ok === true) {
      await this.call("POST", "/shutdown", {}, 5e3);
      const deadline = Date.now() + 8e3;
      while (Date.now() < deadline) {
        await sleep(300);
        const again = await this.health();
        if (!(again.status === 200 && again.json?.ok === true)) break;
      }
      const still = await this.health();
      if (still.status === 200 && still.json?.ok === true) {
        return { ok: false, online: true, error: "broker \u672A\u80FD\u5728 8 \u79D2\u5185\u505C\u6B62\uFF0C\u8BF7\u7A0D\u540E\u91CD\u8BD5\u6216\u624B\u52A8\u7ED3\u675F\u8FDB\u7A0B\u3002" };
      }
    }
    return await this.startBroker();
  }
};

// src/routes.ts
var PREFIX = "/api/dsh-kp-bridge";
function writeJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "referrer-policy": "no-referrer"
  });
  res.end(payload);
}
function readJsonBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let aborted = false;
    req.on("data", (c) => {
      size += c.length;
      if (size > 64 * 1024) {
        aborted = true;
        resolve(void 0);
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (aborted) return;
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(text);
        resolve(parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : void 0);
      } catch {
        resolve(void 0);
      }
    });
    req.on("error", () => resolve(void 0));
  });
}
function bridgeAuthRejection(request, connection) {
  if (connection === void 0 || connection === null) return 503;
  const admit = connection.admit;
  if (typeof admit !== "function") return 503;
  try {
    const admission = admit.call(connection, request);
    if (admission && typeof admission === "object") {
      if ("rejection" in admission) return admission.rejection;
      if ("peer" in admission) return void 0;
    }
    return 503;
  } catch {
    return 503;
  }
}
function sameOriginRequest(req) {
  const host = req.headers.host;
  if (typeof host !== "string" || !host) return false;
  if (req.headers["sec-fetch-site"] === "cross-site") return false;
  const origin = req.headers.origin;
  if (origin !== void 0) {
    try {
      if (new URL(origin).host !== host) return false;
    } catch {
      return false;
    }
  }
  return true;
}
function failure(r, fallback, extra = {}) {
  return { ok: false, error: r.error || fallback, status: r.status, ...extra };
}
function makeRoutes(client, guard) {
  const route = (name, handler) => ({
    kind: "exact",
    path: `${PREFIX}/${name}`,
    handler: async (req, res) => {
      if (!guard(req, res)) return;
      let body = {};
      if (req.method === "POST") {
        body = await readJsonBody(req);
        if (body === void 0) {
          writeJson(res, 400, { ok: false, error: "malformed JSON body" });
          return;
        }
      }
      try {
        await handler(body, req, res);
      } catch (e) {
        writeJson(res, 200, { ok: false, error: String(e?.message || e) });
      }
    }
  });
  return [
    route("status", async (_body, _req, res) => {
      writeJson(res, 200, await client.status());
    }),
    route("start", async (_body, _req, res) => {
      writeJson(res, 200, await client.startBroker());
    }),
    route("restart", async (_body, _req, res) => {
      writeJson(res, 200, await client.restartBroker());
    }),
    route("unlock", async (body, _req, res) => {
      const password = typeof body.password === "string" ? body.password : "";
      if (!password) {
        writeJson(res, 200, { ok: false, error: "\u8BF7\u8F93\u5165\u4E3B\u5BC6\u7801" });
        return;
      }
      const r = await client.call("POST", "/unlock", { password, remember: body.remember === true }, 6e4);
      if (r.status === 200) {
        writeJson(res, 200, { ok: true, locked: r.json?.locked, remembered: r.json?.remembered });
      } else {
        writeJson(res, 200, failure(r, "\u89E3\u9501\u5931\u8D25"));
      }
    }),
    route("lock", async (_body, _req, res) => {
      const r = await client.call("POST", "/lock", {}, 1e4);
      writeJson(res, 200, r.status === 200 ? { ok: true, ...r.json } : failure(r, "\u9501\u5B9A\u5931\u8D25"));
    }),
    route("forget", async (_body, _req, res) => {
      const r = await client.call("POST", "/forget", {}, 1e4);
      writeJson(res, 200, r.status === 200 ? { ok: true, ...r.json } : failure(r, "\u6E05\u9664\u5931\u8D25"));
    }),
    route("entries", async (body, _req, res) => {
      const q = typeof body.query === "string" ? body.query.slice(0, 200) : "";
      const limit = Math.max(1, Math.min(1e3, Math.floor(Number(body.limit) || 500)));
      const r = await client.entries(q, limit);
      if (r.status !== 200) {
        writeJson(res, 200, failure(r, "\u8BFB\u53D6\u6761\u76EE\u5931\u8D25", { items: [] }));
        return;
      }
      const items = Array.isArray(r.json?.items) ? r.json.items : [];
      writeJson(res, 200, {
        ok: true,
        count: r.json?.count ?? items.length,
        items,
        truncated: r.json?.truncated === true
      });
    }),
    route("totp", async (body, _req, res) => {
      const entry = typeof body.entry === "string" ? body.entry.trim() : "";
      if (!entry) {
        writeJson(res, 200, { ok: false, error: "entry \u5FC5\u586B" });
        return;
      }
      const r = await client.call("GET", "/totp?entry=" + encodeURIComponent(entry), void 0, 3e4);
      if (r.status !== 200) {
        writeJson(res, 200, failure(r, "\u8BFB\u53D6 TOTP \u5931\u8D25"));
        return;
      }
      writeJson(res, 200, {
        ok: true,
        code: r.json?.code,
        remaining: r.json?.remaining,
        period: r.json?.period ?? 30,
        entry: r.json?.entry ?? entry
      });
    }),
    route("policy-get", async (_body, _req, res) => {
      const r = await client.call("GET", "/policy", void 0, 8e3);
      if (r.status !== 200) {
        writeJson(res, 200, failure(r, "\u8BFB\u53D6\u7B56\u7565\u5931\u8D25"));
        return;
      }
      writeJson(res, 200, { ok: true, ...r.json });
    }),
    route("policy-save", async (body, _req, res) => {
      const patch = body.patch && typeof body.patch === "object" && !Array.isArray(body.patch) ? body.patch : null;
      if (!patch) {
        writeJson(res, 200, { ok: false, error: "\u7F3A\u5C11 patch \u5BF9\u8C61" });
        return;
      }
      const r = await client.savePolicy(patch);
      if (r.status !== 200) {
        writeJson(res, 200, failure(r, "\u4FDD\u5B58\u7B56\u7565\u5931\u8D25"));
        return;
      }
      writeJson(res, 200, { ok: true, ...r.json });
    }),
    route("database-set", async (body, _req, res) => {
      const database = typeof body.database === "string" ? body.database.trim() : "";
      if (!database || database.length > 4096) {
        writeJson(res, 200, { ok: false, error: "\u8BF7\u586B\u5199\u51ED\u8BC1\u5E93\u6587\u4EF6\u8DEF\u5F84" });
        return;
      }
      const r = await client.setDatabase(database);
      writeJson(res, 200, r.ok ? { ok: true, ...r } : { ok: false, error: r.error || "\u5207\u6362\u51ED\u8BC1\u5E93\u5931\u8D25" });
    }),
    route("approvals", async (_body, _req, res) => {
      const r = await client.approvals();
      if (r.status === 200) {
        writeJson(res, 200, {
          ok: true,
          items: r.json?.items ?? [],
          history: Array.isArray(r.json?.history) ? r.json.history : [],
          grants: Array.isArray(r.json?.grants) ? r.json.grants : []
        });
      } else {
        writeJson(res, 200, failure(r, "\u8BFB\u53D6\u5BA1\u6279\u961F\u5217\u5931\u8D25", { items: [], history: [], grants: [] }));
      }
    }),
    route("approval-decide", async (body, _req, res) => {
      const id = typeof body.id === "string" ? body.id : "";
      const choice = typeof body.choice === "string" ? body.choice : "";
      if (!id || !["once", "until_lock", "deny"].includes(choice)) {
        writeJson(res, 200, { ok: false, error: "\u53C2\u6570\u975E\u6CD5" });
        return;
      }
      const r = await client.call("POST", "/approvals/decide", { id, choice }, 1e4);
      writeJson(res, 200, r.status === 200 ? { ok: true } : failure(r, "\u5BA1\u6279\u5931\u8D25"));
    }),
    route("grants-revoke", async (body, _req, res) => {
      const entry = typeof body.entry === "string" ? body.entry.trim() : "";
      const host = typeof body.host === "string" ? body.host.trim() : "";
      const action = typeof body.action === "string" ? body.action.trim() : "";
      if (!entry || !host) {
        writeJson(res, 200, { ok: false, error: "\u7F3A\u5C11 entry \u6216 host" });
        return;
      }
      const r = await client.revokeGrant(entry, host, action || void 0);
      writeJson(res, 200, r.status === 200 ? { ok: true, ...r.json } : failure(r, "\u64A4\u9500\u6388\u6743\u5931\u8D25"));
    }),
    route("audit", async (body, _req, res) => {
      const n = Math.max(1, Math.min(500, Math.floor(Number(body.tail) || 30)));
      const action = typeof body.action === "string" ? body.action.trim() : "";
      const entry = typeof body.entry === "string" ? body.entry.trim() : "";
      const qs = new URLSearchParams({ tail: String(n) });
      if (action) qs.set("action", action);
      if (entry) qs.set("entry", entry);
      const r = await client.call("GET", `/audit?${qs.toString()}`, void 0, 15e3);
      if (r.status === 200) {
        writeJson(res, 200, { ok: true, count: r.json?.count ?? 0, items: r.json?.items ?? [] });
      } else {
        writeJson(res, 200, failure(r, "\u8BFB\u53D6\u5BA1\u8BA1\u5931\u8D25", { items: [] }));
      }
    }),
    route("audit-verify", async (_body, _req, res) => {
      const r = await client.call("POST", "/audit/verify", {}, 3e4);
      if (r.status === 200) writeJson(res, 200, { ok: true, result: r.json });
      else writeJson(res, 200, failure(r, "\u6821\u9A8C\u5931\u8D25"));
    }),
    route("diagnostics", async (_body, _req, res) => {
      writeJson(res, 200, await client.diagnostics());
    })
  ];
}

// src/tools.ts
import { defineTool } from "@deepseek-ai/dsh-tools";
var TEXT_OUTPUT = {
  schema: { type: "string" },
  render: (_args, value) => [{ type: "text", text: String(value ?? "") }]
};
function isCancelledError(r) {
  return r.aborted === true || r.error === "\u8BF7\u6C42\u5DF2\u53D6\u6D88";
}
function clip(text, max) {
  const s = String(text ?? "");
  if (s.length <= max) return s;
  return s.slice(0, max) + `
\u2026[\u5DF2\u622A\u65AD\uFF0C\u5171 ${s.length} \u5B57\u7B26\uFF0C\u663E\u793A\u524D ${max} \u5B57\u7B26]`;
}
function brokerErrorText(r, extra = "") {
  if (isCancelledError(r)) return "\u8BF7\u6C42\u5DF2\u53D6\u6D88\uFF08\u51ED\u8BC1\u6865\u64CD\u4F5C\u672A\u5B8C\u6210\uFF09\u3002";
  if (r.offline) {
    return "\u51ED\u8BC1\u6865 broker \u672A\u8FD0\u884C\uFF1A\u8BF7\u8BA9\u7528\u6237\u5728 DSH \u4FA7\u680F\u300C\u51ED\u8BC1\u6865\u300D\u9762\u677F\u70B9\u300C\u542F\u52A8 broker\u300D\u3002";
  }
  const suffix = extra && (r.status === 403 || r.status === 404) ? ` ${extra}` : "";
  if (r.status === 423) return "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A\uFF1A\u8BF7\u8BA9\u7528\u6237\u5728 DSH \u4FA7\u680F\u300C\u51ED\u8BC1\u6865\u300D\u9762\u677F\u89E3\u9501\uFF08\u6216\u5728\u672C\u673A\u7EC8\u7AEF\u8FD0\u884C kp unlock\uFF09\u3002";
  if (r.status === 403) return `\u88AB\u51ED\u8BC1\u6865\u7B56\u7565\u62D2\u7EDD\uFF1A${r.error || "forbidden"}${suffix}`;
  if (r.status === 401) return "\u4E3B\u5BC6\u7801\u9519\u8BEF\u6216\u51ED\u8BC1\u5E93\u65E0\u6CD5\u89E3\u9501\u3002";
  if (r.status === 429) return `\u89E3\u9501\u5C1D\u8BD5\u8FC7\u591A\uFF1A${r.error || "\u8BF7\u7A0D\u540E\u518D\u8BD5"}`;
  if (r.status === 0) return `\u51ED\u8BC1\u6865\u8BF7\u6C42\u5931\u8D25\uFF1A${r.error || "\u672A\u77E5\u9519\u8BEF"}`;
  return `\u51ED\u8BC1\u6865\u8FD4\u56DE HTTP ${r.status}\uFF1A${r.error || "\u672A\u77E5\u9519\u8BEF"}${suffix}`;
}
function registerTools(ctx, client) {
  const register = (name, tool) => {
    ctx.effect(() => ctx.tools.register(defineTool({ name, output: TEXT_OUTPUT, ...tool })), `kp-bridge: tool ${name}`);
  };
  register("cred_status", {
    description: "\u67E5\u770B\u672C\u673A\u51ED\u8BC1\u6865\uFF08kp-broker\uFF09\u72B6\u6001\uFF1A\u662F\u5426\u5DF2\u9501\u5B9A\u3001\u6761\u76EE\u6570\u3001\u662F\u5426\u5DF2\u7528 DPAPI \u8BB0\u4F4F\u4E3B\u5BC6\u7801\uFF0C\u4EE5\u53CA\u4E3B\u673A\u7B56\u7565\u6458\u8981\u3002\u4E0D\u4F1A\u8FD4\u56DE\u4EFB\u4F55\u5BC6\u7801\u3002\u82E5 locked=true\uFF0C\u8BA9\u7528\u6237\u5728 DSH \u4FA7\u680F\u300C\u51ED\u8BC1\u6865\u300D\u9762\u677F\u89E3\u9501\uFF0C\u4E0D\u8981\u81EA\u884C\u8BFB\u53D6 KeePass \u5E93\u3002",
    parameters: {},
    async execute(_args, exec) {
      const signal = exec?.signal;
      const st = await client.status(signal);
      if (signal?.aborted || st.aborted) return "\u8BF7\u6C42\u5DF2\u53D6\u6D88\uFF08\u51ED\u8BC1\u6865\u72B6\u6001\u67E5\u8BE2\u88AB\u8C03\u7528\u65B9\u4E2D\u6B62\uFF09\u3002";
      if (!st.online) {
        return `\u51ED\u8BC1\u6865\u672A\u8FD0\u884C\u6216\u4E0D\u53EF\u8FBE\uFF1A${st.error || "\u672A\u77E5\u539F\u56E0"}
\u7528\u6237\u53EF\u5728 DSH \u4FA7\u680F\u300C\u51ED\u8BC1\u6865\u300D\u9762\u677F\u70B9\u300C\u542F\u52A8 broker\u300D\u3002`;
      }
      const h = st.health || {};
      const sessionMode = h.lock_mode === "dsh_session" || st.policy?.lockMode === "dsh_session";
      const idleMinutes = Number(h.idle_lock_minutes ?? st.policy?.idleLockMinutes ?? 0) || 0;
      const lockOnScreen = h.lock_on_lock_screen === true || st.policy?.lockOnLockScreen === true;
      const lockOnResume = h.lock_on_resume === true || st.policy?.lockOnResume === true;
      const autoLockSummary = [
        `\u7A7A\u95F2=${idleMinutes > 0 ? `${idleMinutes} \u5206\u949F` : "\u5173\u95ED"}`,
        `\u9501\u5C4F=${lockOnScreen ? "\u5F00" : "\u5173"}`,
        `\u7761\u7720\u5524\u9192=${lockOnResume ? "\u5F00" : "\u5173"}`
      ].join("\uFF1B");
      return [
        `\u51ED\u8BC1\u6865 kp-broker v${h.version || "?"}`,
        h.locked ? "\u72B6\u6001\uFF1A\u5DF2\u9501\u5B9A\uFF08AI \u7684\u51ED\u8BC1\u8BF7\u6C42\u4F1A\u8FD4\u56DE 423\uFF0C\u9700\u8981\u7528\u6237\u89E3\u9501\uFF09" : `\u72B6\u6001\uFF1A\u8FD0\u884C\u4E2D\uFF0C\u5DF2\u89E3\u9501\uFF08${h.entries ?? "?"} \u4E2A\u6761\u76EE\uFF09`,
        sessionMode ? "\u4E3B\u5BC6\u7801\uFF1A\u4F1A\u8BDD\u4FDD\u6301\u6A21\u5F0F\u4E0D\u4FDD\u5B58\uFF08DSH \u91CD\u542F\u540E\u9700\u91CD\u65B0\u89E3\u9501\uFF09" : `\u4E3B\u5BC6\u7801\uFF1A${h.remembered ? "\u5DF2\u7528 DPAPI \u8BB0\u4F4F" : "\u672A\u8BB0\u4F4F\uFF08\u91CD\u542F\u540E\u9700\u89E3\u9501\u4E00\u6B21\uFF09"}`,
        sessionMode ? "\u81EA\u52A8\u9501\u5B9A\uFF1A\u4F1A\u8BDD\u4FDD\u6301\uFF08\u7A7A\u95F2/\u9501\u5C4F/\u7761\u7720\u4E0D\u9501\uFF0C\u76F4\u5230\u624B\u52A8\u9501\u5B9A\u3001\u5207\u6362\u51ED\u8BC1\u5E93\u6216 DSH \u9000\u51FA/\u91CD\u542F\uFF09" : `\u81EA\u52A8\u9501\u5B9A\uFF1A${autoLockSummary}${idleMinutes === 0 && (lockOnScreen || lockOnResume) ? "\uFF08\u7A7A\u95F2\u9501\u5DF2\u5173\uFF0C\u4F46\u5176\u4F59\u81EA\u52A8\u9501\u4ECD\u4F1A\u89E6\u53D1\uFF09" : ""}`,
        `\u7B56\u7565\uFF1A\u4E3B\u673A\u767D\u540D\u5355=${st.policy?.hostEnforcement === "enforce" ? "enforce" : "off"}\uFF1B\u672A\u77E5\u4E3B\u673A\u5BA1\u6279=${st.policy?.approveUnknownHosts ? `\u5F00\uFF08${st.policy?.approvalMode === "dsh" ? "DSH \u5185\u5BA1\u6279\u5361" : "\u684C\u9762\u5F39\u7A97"}\uFF09` : "\u5173"}`
      ].join("\n");
    }
  });
  register("cred_list", {
    description: "\u5217\u51FA\u6216\u641C\u7D22\u51ED\u8BC1\u660E\u7EC6\uFF08\u53EA\u6709\u6761\u76EE\u540D\u3001\u7528\u6237\u540D\u3001URL \u4E09\u5143\u7EC4\uFF1B\u6C38\u4E0D\u8FD4\u56DE\u5BC6\u7801\u6216\u5907\u6CE8\uFF09\u3002\u5148\u6309\u5173\u952E\u8BCD\u641C\u7D22\uFF0C\u518D\u7528\u8FD4\u56DE\u7684\u5B8C\u6574\u6761\u76EE\u540D\u8C03\u7528 cred_http / cred_exec / cred_totp\u3002",
    parameters: {
      query: { type: "string", description: "\u53EF\u9009\u5173\u952E\u8BCD\uFF0C\u5339\u914D\u6761\u76EE\u540D/\u6807\u9898/\u7528\u6237\u540D/URL\uFF1B\u7559\u7A7A\u5217\u51FA\u5168\u90E8" },
      limit: { type: "number", description: "\u6700\u591A\u8FD4\u56DE\u6761\u6570\uFF0C\u9ED8\u8BA4 50\uFF0C\u6700\u5927 200" }
    },
    async execute(args, exec) {
      const q = String(args.query || "").trim();
      const limit = Math.max(1, Math.min(200, Math.floor(Number(args.limit) || 50)));
      const signal = exec?.signal;
      const r = q ? await client.call("GET", "/search?q=" + encodeURIComponent(q), void 0, 3e4, signal) : await client.call("GET", "/list", void 0, 3e4, signal);
      if (r.status !== 200) return brokerErrorText(r);
      const items = Array.isArray(r.json?.items) ? r.json.items : [];
      const shown = items.slice(0, limit);
      const lines = [
        `\u5171 ${items.length} \u6761${items.length > shown.length ? `\uFF0C\u663E\u793A\u524D ${shown.length} \u6761\uFF08\u53EF\u7528 query \u7F29\u5C0F\u8303\u56F4\u6216\u8C03\u5927 limit\uFF09` : ""}\uFF1A`,
        ...shown.map((it) => `- ${it.path || it.title} | \u7528\u6237\u540D=${it.username || "-"} | URL=${it.url || "-"}`)
      ];
      return lines.join("\n");
    }
  });
  register("cred_http", {
    description: "\u901A\u8FC7\u51ED\u8BC1\u6865\u8BF7\u6C42\u4E00\u4E2A HTTP(S) API\uFF1Abroker \u628A\u6761\u76EE\u5BC6\u7801\u653E\u8FDB\u8BA4\u8BC1\u5934\uFF08auth=none|bearer|basic\uFF09\u6216 headers/body \u91CC\u7684 {secret}/{username} \u5360\u4F4D\u7B26\uFF0C\u5BC6\u7801\u4E0D\u8FDB\u547D\u4EE4\u884C/\u5BF9\u8BDD\uFF0C\u54CD\u5E94\u81EA\u52A8\u8131\u654F\u3002\u8FD9\u662F\u9996\u9009\u65B9\u5F0F\uFF08\u4F18\u4E8E\u7528 curl \u4F20 {secret}\uFF09\u3002\u6761\u76EE\u9ED8\u8BA4\u53EA\u5141\u8BB8\u8BBF\u95EE\u5176 URL \u7684 host \u4E0E\u7B56\u7565\u767D\u540D\u5355\uFF1B\u672A\u77E5 host \u53EF\u80FD 403 \u6216\u7B49\u5F85\u5BA1\u6279\u3002\u8FD4\u56DE HTTP \u72B6\u6001\u3001\u54CD\u5E94\u5934\u4E0E\u54CD\u5E94\u4F53\u3002",
    parameters: {
      entry: { type: "string", required: true, description: "\u51ED\u636E\u6761\u76EE\u540D\uFF08cred_list \u8FD4\u56DE\u7684 path\uFF09" },
      url: { type: "string", required: true, description: "\u5B8C\u6574\u7684 http:// \u6216 https:// URL" },
      method: { type: "string", description: "GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS\uFF0C\u9ED8\u8BA4 GET" },
      auth: { type: "string", description: "none\uFF08\u9ED8\u8BA4\uFF09| bearer | basic\uFF1Bbasic \u7528\u6761\u76EE\u7684\u7528\u6237\u540D + \u5BC6\u7801" },
      headers: { type: "string", description: '\u53EF\u9009\uFF1AJSON \u5BF9\u8C61\u5B57\u7B26\u4E32\uFF0C\u5982 {"X-Api-Key":"{secret}"}\uFF1B\u503C\u91CC\u53EF\u7528 {secret}/{username}' },
      body: { type: "string", description: "\u53EF\u9009\u8BF7\u6C42\u4F53\u6587\u672C\uFF1B\u53EF\u542B {secret}" },
      timeout_sec: { type: "number", description: "\u53EF\u9009\u8D85\u65F6\u79D2\u6570\uFF081-300\uFF0C\u9ED8\u8BA4 60\uFF09" },
      follow_redirects: { type: "boolean", description: "\u662F\u5426\u8DDF\u968F\u91CD\u5B9A\u5411\uFF0C\u9ED8\u8BA4 false\uFF1B\u53EA\u5141\u8BB8\u540C\u4E3B\u673A\uFF08\u4E0D\u8DE8 host\u3001\u4E0D\u964D\u7EA7 HTTPS\uFF09" }
    },
    async execute(args, exec) {
      const entry = String(args.entry || "").trim();
      const url = String(args.url || "").trim();
      if (!entry || !url) return "entry \u4E0E url \u5FC5\u586B\u3002";
      let headers = {};
      if (args.headers) {
        try {
          const parsed = JSON.parse(String(args.headers));
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            for (const [k, v] of Object.entries(parsed)) headers[String(k)] = String(v);
          } else return 'headers \u5FC5\u987B\u662F JSON \u5BF9\u8C61\uFF0C\u4F8B\u5982 {"X-Api-Key":"{secret}"}';
        } catch {
          return 'headers \u4E0D\u662F\u5408\u6CD5 JSON\uFF0C\u4F8B\u5982 {"X-Api-Key":"{secret}"}';
        }
      }
      const payload = {
        entry,
        url,
        method: String(args.method || "GET").toUpperCase(),
        auth: String(args.auth || "none").toLowerCase(),
        headers
      };
      if (args.body !== void 0 && args.body !== null) payload.body = String(args.body);
      if (args.follow_redirects === true) payload.follow_redirects = true;
      const secs = Math.max(1, Math.min(300, Number(args.timeout_sec) || 60));
      payload.timeout_sec = secs;
      const r = await client.call("POST", "/http", payload, secs * 1e3 + 15e3, exec?.signal);
      if (r.status !== 200) return brokerErrorText(r, "\uFF08403=\u4E3B\u673A\u7B56\u7565\u6216\u5BA1\u6279\u88AB\u62D2\uFF1B404=\u6761\u76EE\u4E0D\u5B58\u5728\u6216\u65E0\u5BC6\u7801\u5B57\u6BB5\uFF09");
      const j = r.json || {};
      const head = Array.isArray(j.headers) ? j.headers.slice(0, 30).map(([k, v]) => `${k}: ${v}`).join("\n") : "";
      const bodyText = clip(j.body, 16e3);
      const cut = j.truncated || String(j.body ?? "").length > 16e3;
      return `HTTP ${j.status}${cut ? "\uFF08\u54CD\u5E94\u4F53\u5DF2\u622A\u65AD\uFF09" : ""}
${head}

${bodyText}`;
    }
  });
  register("cred_exec", {
    description: "\u7528\u51ED\u636E\u6865\u6267\u884C\u767D\u540D\u5355\u547D\u4EE4\uFF08curl / ssh / mysql / psql / sqlcmd\uFF09\uFF1Aargv[0] \u5FC5\u987B\u662F\u767D\u540D\u5355\u91CC\u7684\u547D\u4EE4\u540D\uFF08\u5982 curl\uFF09\uFF0C\u4E0D\u80FD\u5E26\u8DEF\u5F84\uFF1Bargv \u91CC\u7684 {secret} \u7531 broker \u66FF\u6362\u6210\u6761\u76EE\u5BC6\u7801\uFF0Cstdout/stderr \u81EA\u52A8\u8131\u654F\uFF1B\u4E0D\u80FD\u7528 shell\u3001\u89E3\u91CA\u5668\u6216 ssh \u8DF3\u677F\u3002curl \u7684\u4EE3\u7406/\u91CD\u5B9A\u5411/\u6539\u5199\u76EE\u6807\u9009\u9879\u4EE5\u53CA mysql/psql \u7684\u9ED8\u8BA4/DSN \u4E3B\u673A\u90FD\u4F1A\u6309\u4E3B\u673A\u7B56\u7565\u6821\u9A8C\u3002\u4F18\u5148\u7528 cred_http \u53D1 HTTP\uFF1B\u4EC5\u5728\u9700\u8981 curl \u7279\u6B8A\u53C2\u6570\u3001ssh \u6216\u6570\u636E\u5E93\u5BA2\u6237\u7AEF\u65F6\u4F7F\u7528\u3002\u5BC6\u7801\u4F1A\u88AB\u66FF\u6362\u8FDB\u5B50\u8FDB\u7A0B argv\uFF08\u8FDB\u7A0B\u8868\u53EF\u80FD\u77ED\u6682\u53EF\u89C1\uFF09\uFF0C\u654F\u611F\u573A\u666F\u7528 stdin_secret=true \u8D70 stdin\u3002\u8FD4\u56DE rc\u3001stdout\u3001stderr\u3002",
    parameters: {
      entry: { type: "string", required: true, description: "\u51ED\u636E\u6761\u76EE\u540D\uFF08cred_list \u8FD4\u56DE\u7684 path\uFF09" },
      argv: { type: "array", required: true, items: { type: "string" }, description: '\u5B8C\u6574\u547D\u4EE4\u53C2\u6570\u6570\u7EC4\uFF0Cargv[0] \u53EA\u80FD\u662F\u767D\u540D\u5355\u547D\u4EE4\u540D\uFF08\u4E0D\u80FD\u662F\u8DEF\u5F84\uFF09\uFF0C\u5982 ["curl","-s","-u","user:{secret}","https://\u2026"]' },
      stdin_secret: { type: "boolean", description: "true \u65F6\u628A\u5BC6\u7801\u4F5C\u4E3A stdin \u7B2C\u4E00\u884C\uFF08\u5982 mysql -u root\uFF09\uFF0C\u800C\u4E0D\u662F\u66FF\u6362 {secret}" }
    },
    async execute(args, exec) {
      const entry = String(args.entry || "").trim();
      const argv = Array.isArray(args.argv) ? args.argv.map((x) => String(x)) : [];
      if (!entry || argv.length === 0) return "entry \u4E0E argv \u5FC5\u586B\u3002";
      const r = await client.call(
        "POST",
        "/exec",
        { entry, argv, stdin_secret: args.stdin_secret === true },
        75e3,
        exec?.signal
      );
      if (r.status !== 200) return brokerErrorText(r, "\uFF08403=\u547D\u4EE4\u4E0D\u5728\u767D\u540D\u5355/\u53C2\u6570\u88AB\u7981/\u4E3B\u673A\u4E0D\u5141\u8BB8\uFF1B404=\u6761\u76EE\u4E0D\u5B58\u5728\uFF09");
      const j = r.json || {};
      return `rc=${j.rc}
--- stdout ---
${clip(j.stdout, 16e3)}
--- stderr ---
${clip(j.stderr, 6e3)}`;
    }
  });
  register("cred_totp", {
    description: "\u53D6\u6761\u76EE\u5F53\u524D\u7684 TOTP \u4E00\u6B21\u6027\u9A8C\u8BC1\u7801\uFF086-8 \u4F4D\uFF09\u4E0E\u5269\u4F59\u79D2\u6570\u3002\u53EA\u8FD4\u56DE\u9A8C\u8BC1\u7801\uFF0C\u4E0D\u8FD4\u56DE TOTP \u79CD\u5B50\uFF1B\u6761\u76EE\u6CA1\u8BBE\u7F6E TOTP \u4F1A\u62A5\u9519\u3002\u9A8C\u8BC1\u7801\u4F1A\u8FDB\u5165\u6A21\u578B\u4E0A\u4E0B\u6587\uFF08\u77ED\u65F6\u6709\u6548\uFF09\u3002",
    parameters: {
      entry: { type: "string", required: true, description: "\u51ED\u636E\u6761\u76EE\u540D\uFF08cred_list \u8FD4\u56DE\u7684 path\uFF09" }
    },
    async execute(args, exec) {
      const entry = String(args.entry || "").trim();
      if (!entry) return "entry \u5FC5\u586B\u3002";
      const r = await client.call("GET", "/totp?entry=" + encodeURIComponent(entry), void 0, 3e4, exec?.signal);
      if (r.status !== 200) return brokerErrorText(r, "\uFF08404=\u8BE5\u6761\u76EE\u4E0D\u5B58\u5728\u6216\u6CA1\u8BBE\u7F6E TOTP\uFF09");
      const j = r.json || {};
      return `\u4E00\u6B21\u6027\u9A8C\u8BC1\u7801\uFF1A${j.code}\uFF08\u5269\u4F59 ${j.remaining ?? "?"} \u79D2\uFF0C\u5468\u671F ${j.period ?? 30} \u79D2\uFF09`;
    }
  });
  register("cred_audit", {
    description: "\u67E5\u770B\u51ED\u8BC1\u6865\u5BA1\u8BA1\u65E5\u5FD7\u6216\u6821\u9A8C\u54C8\u5E0C\u94FE\u3002action=tail\uFF08\u9ED8\u8BA4\uFF09\u8FD4\u56DE\u6700\u8FD1 N \u6761\uFF08\u9ED8\u8BA4 30\uFF0C\u6700\u5927 200\uFF09\uFF0C\u53EA\u542B\u52A8\u4F5C\u3001\u6761\u76EE\u540D\u3001\u547D\u4EE4\u5360\u4F4D\u7B26\u3001\u72B6\u6001\u7801\u3001\u5B57\u8282\u6570\uFF0C\u7EDD\u4E0D\u542B\u5BC6\u7801\uFF1Baction=verify \u91CD\u7B97\u6574\u6761\u54C8\u5E0C\u94FE\uFF0C\u82E5\u88AB\u7BE1\u6539\u4F1A\u6307\u51FA first_bad \u884C\u53F7\u3002",
    parameters: {
      action: { type: "string", description: "tail\uFF08\u9ED8\u8BA4\uFF09| verify" },
      limit: { type: "number", description: "tail \u7684\u6761\u6570\uFF0C\u9ED8\u8BA4 30\uFF0C\u6700\u5927 200" }
    },
    async execute(args, exec) {
      const action = String(args.action || "tail").toLowerCase();
      if (action === "verify") {
        const r2 = await client.call("POST", "/audit/verify", {}, 3e4, exec?.signal);
        if (r2.status !== 200) return brokerErrorText(r2);
        return JSON.stringify(r2.json);
      }
      const n = Math.max(1, Math.min(200, Math.floor(Number(args.limit) || 30)));
      const r = await client.call("GET", "/audit?tail=" + n, void 0, 15e3, exec?.signal);
      if (r.status !== 200) return brokerErrorText(r);
      const items = Array.isArray(r.json?.items) ? r.json.items : [];
      return items.map((it) => JSON.stringify(it)).join("\n") || "\uFF08\u5BA1\u8BA1\u4E3A\u7A7A\uFF09";
    }
  });
}

// src/auth-context.ts
function bindConnectionAuthContext(sctx, onChange, onDispose) {
  if (typeof sctx?.inject !== "function") return;
  let bound = false;
  const bind = (actx) => {
    if (bound) return;
    bound = true;
    onChange(actx);
    try {
      actx.effect(
        () => () => {
          bound = false;
          onDispose?.(actx);
        },
        "kp-bridge: connection auth context"
      );
    } catch {
    }
  };
  for (const key of ["connection:authentication", "connection.authentication"]) {
    try {
      sctx.inject([key], bind);
    } catch {
    }
  }
}

// src/host.ts
var inject = ["tools"];
var Config = Schema.object({
  brokerDir: Schema.string().description("Deprecated (pre-0.4): directory that may hold a legacy broker/config.json; read once during migration, then ignored.").volatile(),
  brokerConfig: Schema.string().description("Advanced: explicit broker config.json path (default: <stateDir>/config.json).").volatile(),
  stateDir: Schema.string().description("Directory for config.json, the local auth token, DPAPI blob, audit log and broker.log (default: %LOCALAPPDATA%/kp-broker).").volatile(),
  python: Schema.string().description("Deprecated (pre-0.4): Python interpreter setting; the broker is now a native Node engine and no Python is used.").volatile(),
  port: Schema.number().description("Broker port override (default: config.json port, or 18765).").volatile(),
  database: Schema.string().description("Deprecated (pre-0.4): vault path override; migrated once into broker config, after which edit the vault path from the Overview panel.").volatile()
});
var CONFIG_KEYS = ["brokerDir", "brokerConfig", "stateDir", "python", "port", "database"];
function configValue(value) {
  const v = value;
  return v && typeof v.get === "function" ? v.get() : value;
}
function livePluginConfig(config) {
  const source = config && typeof config === "object" ? config : {};
  const out = {};
  for (const key of CONFIG_KEYS) {
    Object.defineProperty(out, key, {
      enumerable: true,
      get: () => configValue(source[key])
    });
  }
  return out;
}
function apply(ctx, config = {}) {
  const client = new BrokerClient(livePluginConfig(config), { managedByDsh: true });
  registerTools(ctx, client);
  ctx.inject(["commands"], (cctx) => {
    const register = (def, label) => {
      try {
        cctx.effect(() => cctx.commands.register(def), `kp-bridge: command ${label}`);
      } catch {
      }
    };
    register(
      {
        name: "cred-status",
        description: "Show the local credential bridge status (never returns passwords)",
        handler: async () => {
          const st = await client.status();
          if (!st.online) {
            return { kind: "error", text: `Credential bridge is offline: ${st.error || "unknown"}. Open the \u51ED\u8BC1\u6865 panel to start it.` };
          }
          const h = st.health || {};
          const text = h.locked ? "Credential bridge: locked. Open the \u51ED\u8BC1\u6865 panel in the sidebar to unlock." : `Credential bridge: unlocked (${h.entries ?? "?"} entries, v${h.version || "?"}).`;
          return { kind: "success", text };
        }
      },
      "cred-status"
    );
    register(
      {
        name: "cred-lock",
        description: "Lock the credential bridge vault now",
        handler: async () => {
          const r = await client.call("POST", "/lock", {}, 1e4);
          if (r.status === 200) return { kind: "success", text: "Credential bridge vault locked. AI credential calls are now refused." };
          return { kind: "error", text: `Could not lock: ${r.error || `HTTP ${r.status}`}` };
        }
      },
      "cred-lock"
    );
    register(
      {
        name: "cred-unlock",
        description: "Unlock the credential bridge vault (opens guidance; the master password is only entered in the \u51ED\u8BC1\u6865 panel)",
        handler: async () => {
          const st = await client.status();
          if (!st.online) {
            return { kind: "error", text: "Credential bridge is offline. Open the \u51ED\u8BC1\u6865 panel in the sidebar and click \u201CStart broker\u201D." };
          }
          if (!st.health?.locked) {
            return { kind: "success", text: "Credential bridge is already unlocked." };
          }
          return { kind: "error", text: "Vault is locked. Open the \u51ED\u8BC1\u6865 panel in the sidebar and enter the master password there \u2014 master passwords are never accepted in chat or slash commands." };
        }
      },
      "cred-unlock"
    );
  });
  ctx.inject(["webServer"], (sctx) => {
    let connectionContext = sctx;
    bindConnectionAuthContext(
      sctx,
      (actx) => {
        connectionContext = actx;
      },
      (actx) => {
        if (connectionContext === actx) connectionContext = sctx;
      }
    );
    const guard = (req, res) => {
      let connection;
      try {
        connection = connectionContext.get("connection");
      } catch {
        connection = void 0;
      }
      const rejection = bridgeAuthRejection(req, connection);
      if (rejection !== void 0) {
        res.writeHead(typeof rejection === "number" ? rejection : 503, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "host authentication required" }));
        return false;
      }
      if (!sameOriginRequest(req)) {
        res.writeHead(403, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "same-origin request required" }));
        return false;
      }
      if (req.method !== "POST") {
        res.writeHead(405, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "method not allowed: " + String(req.method || "") }));
        return false;
      }
      return true;
    };
    const routes = makeRoutes(client, guard);
    for (const route of routes) {
      sctx.effect(() => sctx.get("webServer").register(route), `kp-bridge: ${route.path}`);
    }
  });
  try {
    if (retireLegacyAutostart()) {
      console.log("[dsh-credential-bridge] \u5DF2\u79FB\u9664\u65E7\u7248 Windows \u767B\u5F55\u81EA\u542F\u5FEB\u6377\u65B9\u5F0F\uFF1Bbroker \u73B0\u5728\u968F DSH \u542F\u505C\u3002");
    }
  } catch {
  }
  const timer = setTimeout(() => {
    void client.startBroker().then((r) => {
      if (!r.ok) console.error("[dsh-credential-bridge] broker \u81EA\u52A8\u542F\u52A8\u5931\u8D25: " + (r.error || "\u672A\u77E5\u9519\u8BEF"));
    }).catch((e) => {
      console.error("[dsh-credential-bridge] broker \u81EA\u52A8\u542F\u52A8\u5F02\u5E38: " + String(e?.message || e));
    });
  }, 0);
  timer.unref?.();
}
export {
  BrokerClient,
  Config,
  apply,
  inject,
  resolveConfig,
  resolvePaths,
  retireLegacyAutostart
};
