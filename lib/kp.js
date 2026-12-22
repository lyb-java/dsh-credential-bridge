#!/usr/bin/env node

// src/broker/cli.ts
import fs3 from "node:fs";
import http from "node:http";
import os2 from "node:os";
import path3 from "node:path";
import readline from "node:readline";
import { spawnSync } from "node:child_process";

// src/broker/config.ts
import fs2 from "node:fs";
import path2 from "node:path";

// src/shared/state.ts
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
function expandVars(input) {
  let out2 = input;
  if (out2 === "~" || out2.startsWith("~/") || out2.startsWith("~\\")) {
    out2 = path.join(os.homedir(), out2.slice(1));
  }
  out2 = out2.replace(/%([^%]+)%/g, (_m, name) => process.env[name] ?? `${name}`);
  out2 = out2.replace(/\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_m, braced, bare) => {
    const name = String(braced ?? bare);
    return process.env[name] ?? "";
  });
  return out2;
}
function resolveStateDir(explicit) {
  const picked = explicit || process.env.KP_STATE_DIR;
  if (picked) return path.resolve(expandVars(picked));
  const base = process.env.LOCALAPPDATA || os.homedir();
  return path.join(base, "kp-broker");
}
function configRoot(raw, configPath2) {
  const base = path.dirname(path.resolve(configPath2));
  const pathsRoot = raw && typeof raw.paths_root === "string" ? raw.paths_root.trim() : "";
  if (pathsRoot) return path.resolve(base, expandVars(pathsRoot));
  if (process.env.KP_WORKSPACE_ROOT) return path.resolve(expandVars(process.env.KP_WORKSPACE_ROOT));
  return base;
}
function configPathValue(raw, key, configPath2) {
  const value = raw && raw[key];
  if (typeof value !== "string" || !value.trim()) return null;
  const expanded = expandVars(value);
  const absolute = path.isAbsolute(expanded) || /^[A-Za-z]:[\\/]/.test(expanded);
  return absolute ? expanded : path.resolve(configRoot(raw, configPath2), expanded);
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
  const stateDir2 = resolveStateDir(options.stateDir);
  const explicit = options.explicitConfig || process.env.KP_BROKER_CONFIG;
  let configPath2;
  let migrated = false;
  let created = false;
  if (explicit) {
    configPath2 = path.resolve(expandVars(explicit));
    if (!fs.existsSync(configPath2)) throw new Error(`\u914D\u7F6E\u6587\u4EF6\u4E0D\u5B58\u5728\uFF1A${configPath2}`);
  } else {
    configPath2 = path.join(stateDir2, "config.json");
    if (!fs.existsSync(configPath2)) {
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
        fs.mkdirSync(stateDir2, { recursive: true });
        migrateLegacyConfigFile(legacy, configPath2);
        migrated = true;
      } else {
        safeWriteJson(configPath2, defaultBrokerConfig());
        created = true;
      }
    }
  }
  return { configPath: configPath2, stateDir: stateDir2, migrated, created };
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
function nodePackageRoot(importMetaUrl) {
  return path.resolve(path.dirname(fileURLToPath(importMetaUrl)), "..");
}

// src/broker/config.ts
function whichCommand(prog) {
  if (!prog) return null;
  if (path2.isAbsolute(prog) && fs2.existsSync(prog)) return prog;
  const dirs = (process.env.PATH || "").split(path2.delimiter).map((d) => d.trim().replace(/^"|"$/g, "")).filter(Boolean);
  const exts = process.platform === "win32" ? (process.env.PATHEXT || ".COM;.EXE;.BAT;.CMD").split(";").filter((e) => /^\.(exe|com)$/i.test(e)) : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const cand = path2.join(dir, prog + ext);
      try {
        if (fs2.statSync(cand).isFile()) return cand;
      } catch {
      }
    }
  }
  return null;
}
function loadConfig(configPath2) {
  const abs = path2.resolve(configPath2);
  const rawText = fs2.readFileSync(abs, "utf8");
  const cfg = JSON.parse(rawText);
  for (const key of ["database", "index_file"]) {
    const resolved = configPathValue(cfg, key, abs);
    if (resolved) cfg[key] = resolved;
  }
  if (typeof cfg.keepassxc_cli === "string" && cfg.keepassxc_cli.trim()) {
    const rawCli = cfg.keepassxc_cli.trim();
    if (isPathLike(rawCli)) {
      const resolved = configPathValue(cfg, "keepassxc_cli", abs);
      if (resolved) cfg.keepassxc_cli = resolved;
    } else {
      cfg.keepassxc_cli = rawCli;
    }
  }
  const cli = cfg.keepassxc_cli;
  if (typeof cli === "string" && cli) {
    let exists = false;
    try {
      exists = fs2.statSync(cli).isFile();
    } catch {
      exists = false;
    }
    if (!exists) {
      const found = whichCommand(cli);
      if (found) cfg.keepassxc_cli = found;
    }
  }
  const defaults = defaultBrokerConfig();
  cfg.host = typeof cfg.host === "string" && cfg.host.trim() ? cfg.host : defaults.host;
  cfg.port ??= defaults.port;
  const mergeSection = (key) => {
    const supplied = cfg[key];
    const extra = supplied && typeof supplied === "object" && !Array.isArray(supplied) ? supplied : {};
    return { ...structuredClone(defaults[key]), ...extra };
  };
  cfg.exec = mergeSection("exec");
  cfg.ssh = mergeSection("ssh");
  cfg.command_overrides ??= {};
  cfg.write = mergeSection("write");
  cfg.security = mergeSection("security");
  cfg.policy = mergeSection("policy");
  cfg.http = mergeSection("http");
  cfg._config_path = abs;
  return cfg;
}

// src/broker/cli.ts
var HELP = `kp \u2014\u2014 kp-broker \u7684\u547D\u4EE4\u884C\u5BA2\u6237\u7AEF\uFF08Node \u539F\u751F\uFF09

  kp status                              \u770B broker \u662F\u5426\u5728\u8DD1
  kp stop                                \u8BA9 broker \u9000\u51FA\uFF08\u6E05\u6389\u5185\u5B58\u91CC\u7684\u4E3B\u5BC6\u7801\uFF09
  kp unlock [--remember] [--password-stdin]   \u89E3\u9501\uFF08--remember \u7528 DPAPI \u8BB0\u4F4F\u4E3B\u5BC6\u7801\uFF09
  kp remember [--password-stdin]         \u89E3\u9501\u5E76\u7528 DPAPI \u8BB0\u4F4F\u4E3B\u5BC6\u7801
  kp lock                                \u7ACB\u5373\u9501\u5B9A\uFF08\u6E05\u5185\u5B58\u4E3B\u5BC6\u7801\uFF0CAI \u8C03\u7528\u5C06 423\uFF09
  kp forget                              \u5220\u9664\u5DF2\u8BB0\u4F4F\u7684\u4E3B\u5BC6\u7801\uFF08master.dpapi\uFF09
  kp list [--json]                       \u5217\u5168\u90E8\u6761\u76EE\uFF08\u6761\u76EE\u540D / \u7528\u6237\u540D / URL\uFF09
  kp search <\u5173\u952E\u8BCD> [--json]             \u8FC7\u6EE4
  kp index                               \u91CD\u65B0\u751F\u6210\u7D22\u5F15 Markdown\uFF08config.index_file\uFF09
  kp http <\u6761\u76EE> <url> [--method M] [--auth bearer|basic|none] [--header 'K: V']
         [--data D | --data-base64 B] [--follow] [--timeout N] [--json]
  kp totp <\u6761\u76EE> [--json]                 \u53D6\u5F53\u524D TOTP \u4E00\u6B21\u6027\u7801\uFF08\u4E0D\u56DE\u79CD\u5B50\uFF09
  kp audit [tail [N]] | kp audit verify  \u770B\u5BA1\u8BA1 / \u6821\u9A8C\u54C8\u5E0C\u94FE
  kp autostart on|off|status             \u767B\u5F55\u81EA\u542F\u5FEB\u6377\u65B9\u5F0F\uFF08\u542F\u52A8\u6587\u4EF6\u5939\uFF0C\u9ED8\u8BA4\u4E0D\u542F\u7528\uFF09
  kp ssh-load <\u6761\u76EE> [--attachment \u540D\u5B57]   \u628A\u8BE5\u6761\u76EE\u9644\u4EF6\u91CC\u7684\u79C1\u94A5\u8F7D\u5165 ssh-agent
  kp ssh-list / kp ssh-clear              \u5217\u51FA / \u6E05\u7A7A ssh-agent
  kp ssh -- <ssh \u53C2\u6570...>                 \u76F4\u901A OpenSSH\uFF08\u80FD\u8D70 agent\uFF09
  kp exec <\u6761\u76EE> [--stdin-secret] -- <\u547D\u4EE4...>   \u7528\u8BE5\u6761\u76EE\u7684\u5BC6\u7801\u6267\u884C\u767D\u540D\u5355\u547D\u4EE4
  kp mkdir / add / edit / attach / attachments / askpw

\u5BC6\u7801\u5360\u4F4D\u7B26\uFF1A\u547D\u4EE4\u53C2\u6570\u91CC\u5199 {secret}\uFF0Cbroker \u4F1A\u66FF\u6362\u6210\u771F\u5B9E\u5BC6\u7801\u3002
\u4E3B\u5BC6\u7801\u53EA\u5728\u5185\u5B58\u4E2D\uFF1B\u5207\u8BB0\u4E0D\u8981\u7528 -v/--trace \u7B49\u4F1A\u56DE\u663E\u51ED\u636E\u7684\u53C2\u6570\u3002
`;
var ExitError = class extends Error {
  constructor(code) {
    super("exit");
    this.code = code;
  }
  code;
};
var ROOT = nodePackageRoot(import.meta.url);
var stateDir = resolveStateDir();
var configPath = resolveConfig({ packageRoot: ROOT }).configPath;
function readCfg() {
  try {
    return loadConfig(configPath);
  } catch {
    try {
      return JSON.parse(fs3.readFileSync(configPath, "utf8"));
    } catch {
      return {};
    }
  }
}
function baseUrl(cfg) {
  const host = process.env.KP_HOST || cfg.host || "127.0.0.1";
  const port = process.env.KP_PORT || cfg.port || 18765;
  return `http://${host}:${port}`;
}
function token() {
  try {
    const t = fs3.readFileSync(path3.join(stateDir, "token"), "utf8").trim();
    if (t) return t;
  } catch {
  }
  process.stderr.write(`\u627E\u4E0D\u5230 token\uFF1A${path3.join(stateDir, "token")}
broker \u8FD8\u6CA1\u542F\u52A8\u8FC7\uFF1F\u5148\u5728 DSH \u4FA7\u680F\u300C\u51ED\u8BC1\u6865\u300D\u9762\u677F\u70B9\u300C\u542F\u52A8 broker\u300D
`);
  throw new ExitError(2);
}
function call(apiPath, payload, timeoutMs = 12e4) {
  const cfg = readCfg();
  const url = new URL(apiPath, baseUrl(cfg));
  const tok = token();
  const headers = { Authorization: "Bearer " + tok };
  const body = payload === void 0 ? null : Buffer.from(JSON.stringify(payload), "utf8");
  if (body) {
    headers["Content-Type"] = "application/json; charset=utf-8";
    headers["Content-Length"] = String(body.length);
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (message, code) => {
      if (settled) return;
      settled = true;
      process.stderr.write(message);
      reject(new ExitError(code));
    };
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method: payload === void 0 ? "GET" : "POST",
        headers,
        timeout: timeoutMs
      },
      (res) => {
        const chunks = [];
        res.on("data", (d) => chunks.push(d));
        res.on("end", () => {
          if (settled) return;
          settled = true;
          const text = Buffer.concat(chunks).toString("utf8");
          let obj;
          try {
            obj = text ? JSON.parse(text) : {};
          } catch {
            obj = { error: text || `HTTP ${res.statusCode}` };
          }
          const status = res.statusCode || 0;
          if (status < 200 || status >= 300) {
            process.stderr.write("\u9519\u8BEF: " + String(obj.error ?? obj) + "\n");
            reject(new ExitError(1));
            return;
          }
          resolve(obj);
        });
        const incomplete = (message) => fail("\u9519\u8BEF: " + message + "\n", 1);
        res.on("aborted", () => incomplete("broker \u54CD\u5E94\u88AB\u4E2D\u6B62\uFF08\u8FDE\u63A5\u63D0\u524D\u5173\u95ED\uFF09"));
        res.on("error", (e) => incomplete("broker \u54CD\u5E94\u4E2D\u65AD\uFF1A" + String(e?.message || e)));
        res.on("close", () => {
          if (!res.complete) incomplete("broker \u54CD\u5E94\u4E0D\u5B8C\u6574\uFF08\u8FDE\u63A5\u63D0\u524D\u5173\u95ED\uFF09");
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("\u8BF7\u6C42\u8D85\u65F6")));
    req.on("error", (e) => {
      if (settled) return;
      fail(
        `\u8FDE\u4E0D\u4E0A broker\uFF08${url.origin}\uFF09\uFF1A${e?.message || e}
\u5148\u542F\u52A8 broker\uFF08DSH \u4FA7\u680F\u300C\u51ED\u8BC1\u6865\u300D\u9762\u677F\uFF0C\u6216 node lib/broker.js\uFF09
`,
        2
      );
    });
    if (body) req.write(body);
    req.end();
  });
}
function out(s = "") {
  process.stdout.write(s + "\n");
}
function err(s) {
  process.stderr.write(s + "\n");
}
function firstLine() {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    let done = false;
    rl.once("line", (line) => {
      if (done) return;
      done = true;
      rl.close();
      resolve(line.replace(/[\r\n]+$/, ""));
    });
    rl.once("close", () => {
      if (!done) resolve("");
    });
  });
}
async function hiddenPassword(promptText) {
  if (!process.stdin.isTTY) return await firstLine();
  process.stderr.write(promptText);
  const stdin = process.stdin;
  stdin.setRawMode(true);
  stdin.resume();
  stdin.setEncoding("utf8");
  return await new Promise((resolve) => {
    let value = "";
    const done = (code) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener("data", onData);
      process.stderr.write("\n");
      if (code !== void 0) {
        process.exitCode = code;
        resolve("");
      } else resolve(value);
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") {
          done();
          return;
        }
        if (ch === "") {
          done(130);
          return;
        }
        if (ch === "\x7F" || ch === "\b") value = value.slice(0, -1);
        else value += ch;
      }
    };
    stdin.on("data", onData);
  });
}
function displayWidth(s) {
  let w = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0) || 0;
    const wide = cp >= 4352 && cp <= 4447 || cp >= 11904 && cp <= 42191 || cp >= 44032 && cp <= 55203 || cp >= 63744 && cp <= 64255 || cp >= 65072 && cp <= 65135 || cp >= 65280 && cp <= 65376 || cp >= 65504 && cp <= 65510 || cp >= 127744;
    w += wide ? 2 : 1;
  }
  return w;
}
function pad(s, w) {
  return s + " ".repeat(Math.max(0, w - displayWidth(s)));
}
function table(items) {
  if (!items.length) {
    out("\uFF08\u65E0\u6761\u76EE\uFF09");
    return;
  }
  const w1 = Math.max(...items.map((r) => displayWidth(String(r.path || ""))), 4);
  const w2 = Math.max(...items.map((r) => displayWidth(String(r.username || ""))), 6);
  out(`${pad("\u6761\u76EE", w1)}  ${pad("\u7528\u6237\u540D", w2)}  URL`);
  out(`${"-".repeat(w1)}  ${"-".repeat(w2)}  ---`);
  for (const r of items) out(`${pad(String(r.path || ""), w1)}  ${pad(String(r.username || ""), w2)}  ${r.url || ""}`);
}
async function askPassword(entry) {
  const pw = await hiddenPassword(`\u4E3A\u300C${entry}\u300D\u8BBE\u7F6E\u5BC6\u7801\uFF08\u4E0D\u56DE\u663E\uFF0C\u76F4\u63A5\u5199\u5165 kdbx\uFF09\uFF1A`);
  if (!pw) {
    out("\u5DF2\u53D6\u6D88\uFF08\u5BC6\u7801\u672A\u4FEE\u6539\uFF09");
    return 1;
  }
  const r = await call("/edit", { entry, password: pw });
  out(`\u5DF2\u5199\u5165\uFF1A${r.entry}`);
  return 0;
}
function autostart(rest) {
  const action = rest[0] || "status";
  const lnk = path3.join(
    process.env.APPDATA || os2.homedir(),
    "Microsoft",
    "Windows",
    "Start Menu",
    "Programs",
    "Startup",
    "KP-Broker.lnk"
  );
  if (action === "status") {
    const ok = fs3.existsSync(lnk);
    out(ok ? "\u5DF2\u542F\u7528\u767B\u5F55\u81EA\u542F\uFF1A" + lnk : "\u672A\u542F\u7528\u767B\u5F55\u81EA\u542F");
    return Promise.resolve(ok ? 0 : 1);
  }
  if (action === "off") {
    if (fs3.existsSync(lnk)) {
      try {
        fs3.unlinkSync(lnk);
        out("\u5DF2\u5220\u9664\u767B\u5F55\u81EA\u542F\u5FEB\u6377\u65B9\u5F0F");
        return Promise.resolve(0);
      } catch (e) {
        err(String(e?.message || e));
        return Promise.resolve(1);
      }
    }
    out("\u672A\u542F\u7528\u767B\u5F55\u81EA\u542F");
    return Promise.resolve(0);
  }
  if (action !== "on") {
    err("\u7528\u6CD5: kp autostart on|off|status");
    return Promise.resolve(1);
  }
  if (process.platform !== "win32") {
    err("\u767B\u5F55\u81EA\u542F\u5FEB\u6377\u65B9\u5F0F\u4EC5 Windows \u652F\u6301");
    return Promise.resolve(1);
  }
  const brokerJs = path3.join(ROOT, "lib", "broker.js");
  if (!fs3.existsSync(brokerJs)) {
    err(`\u627E\u4E0D\u5230\u5185\u7F6E broker\uFF1A${brokerJs}`);
    return Promise.resolve(1);
  }
  const args = `"${brokerJs}"` + (process.env.KP_STATE_DIR ? ` --state-dir "${stateDir}"` : "");
  let target = process.execPath;
  let targetArgs = args;
  if (process.versions.electron) {
    target = process.env.ComSpec || "cmd.exe";
    targetArgs = `/c "set ELECTRON_RUN_AS_NODE=1&& "${process.execPath}" ${args}"`;
  }
  const env = {
    ...process.env,
    KP_AUTOSTART_TARGET: target,
    KP_AUTOSTART_ARGS: targetArgs,
    KP_AUTOSTART_WD: path3.dirname(brokerJs),
    KP_AUTOSTART_LNK: lnk
  };
  const ps = "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut($env:KP_AUTOSTART_LNK); $s.TargetPath = $env:KP_AUTOSTART_TARGET; $s.Arguments = $env:KP_AUTOSTART_ARGS; $s.WorkingDirectory = $env:KP_AUTOSTART_WD; $s.WindowStyle = 7; $s.Description = 'kp-broker credential bridge'; $s.Save()";
  const r = spawnSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", ps], { env, encoding: "utf8" });
  if (r.status !== 0 || !fs3.existsSync(lnk)) {
    err((r.stdout || "") + (r.stderr || ""));
    err("\u521B\u5EFA\u767B\u5F55\u81EA\u542F\u5FEB\u6377\u65B9\u5F0F\u5931\u8D25");
    return Promise.resolve(1);
  }
  out("\u5DF2\u521B\u5EFA\u767B\u5F55\u81EA\u542F\u5FEB\u6377\u65B9\u5F0F\uFF1A" + lnk + "\n\uFF08\u4E0B\u6B21\u767B\u5F55\u751F\u6548\uFF1Bbroker \u4F18\u5148\u7528\u5DF2\u8BB0\u4F4F\u7684 DPAPI \u4E3B\u5BC6\u7801\u81EA\u52A8\u89E3\u9501\uFF0C\u5426\u5219\u4FDD\u6301\u9501\u5B9A\uFF0C\u9700\u8981 kp unlock\uFF09");
  return Promise.resolve(0);
}
async function main(argv) {
  if (!argv.length || ["-h", "--help", "help"].includes(argv[0])) {
    out(HELP.trim());
    return 0;
  }
  const cmd = argv[0];
  let rest = argv.slice(1);
  if (cmd === "stop") {
    out(JSON.stringify(await call("/shutdown", {}, 15e3), null, 2));
    return 0;
  }
  if (cmd === "status") {
    out(JSON.stringify(await call("/health", void 0, 15e3), null, 2));
    return 0;
  }
  if (cmd === "lock") {
    out(JSON.stringify(await call("/lock", {}), null, 2));
    return 0;
  }
  if (cmd === "unlock" || cmd === "remember") {
    const remember = cmd === "remember" || rest.includes("--remember");
    rest = rest.filter((a) => a !== "--remember" && a !== "--password-stdin");
    const pw = argv.includes("--password-stdin") ? await firstLine() : await hiddenPassword("KeePassXC \u4E3B\u5BC6\u7801\uFF08\u4E0D\u56DE\u663E\uFF09: ");
    if (!pw) {
      err("\u5DF2\u53D6\u6D88");
      return 1;
    }
    out(JSON.stringify(await call("/unlock", { password: pw, remember }, 6e4), null, 2));
    return 0;
  }
  if (cmd === "forget") {
    out(JSON.stringify(await call("/forget", {}), null, 2));
    return 0;
  }
  if (cmd === "totp") {
    if (!rest.length) {
      err("\u7528\u6CD5: kp totp <\u6761\u76EE> [--json]");
      return 1;
    }
    const asJson = rest.includes("--json");
    const entry = rest.filter((a) => a !== "--json").join(" ");
    const r = await call("/totp?" + new URLSearchParams({ entry }).toString(), void 0, 3e4);
    if (asJson) out(JSON.stringify(r, null, 2));
    else out(`${r.code}  (\u5269\u4F59 ${r.remaining} \u79D2)`);
    return 0;
  }
  if (cmd === "http") {
    if (rest.length < 2) {
      err("\u7528\u6CD5: kp http <\u6761\u76EE> <url> [--method M] [--data D] [--header 'K: V'] [--auth bearer|basic|none] [--json]");
      return 1;
    }
    const entry = rest[0];
    const url = rest[1];
    const payload = { entry, url, method: "GET", headers: {}, auth: "none" };
    let asJson = false;
    let i = 2;
    while (i < rest.length) {
      const a = rest[i];
      if (a === "--json") {
        asJson = true;
        i++;
      } else if (a === "--method" && i + 1 < rest.length) {
        payload.method = rest[i + 1];
        i += 2;
      } else if (a === "--data" && i + 1 < rest.length) {
        payload.body = rest[i + 1];
        i += 2;
      } else if (a === "--data-base64" && i + 1 < rest.length) {
        payload.body = rest[i + 1];
        payload.body_base64 = true;
        i += 2;
      } else if (a === "--auth" && i + 1 < rest.length) {
        payload.auth = rest[i + 1];
        i += 2;
      } else if (a === "--follow") {
        payload.follow_redirects = true;
        i++;
      } else if (a === "--timeout" && i + 1 < rest.length) {
        payload.timeout_sec = Number(rest[i + 1]);
        i += 2;
      } else if (a === "--header" && i + 1 < rest.length) {
        const kv = rest[i + 1];
        const idx = kv.indexOf(":");
        if (idx < 0) {
          err(`--header \u9700\u8981 'K: V' \u5F62\u5F0F: ${kv}`);
          return 1;
        }
        payload.headers[kv.slice(0, idx).trim()] = kv.slice(idx + 1).trim();
        i += 2;
      } else {
        err(`\u672A\u77E5\u53C2\u6570: ${a}`);
        return 1;
      }
    }
    const r = await call("/http", payload, (Number(payload.timeout_sec) || 60) * 1e3 + 15e3);
    if (asJson) {
      out(JSON.stringify(r, null, 2));
      return 0;
    }
    if (r.body !== void 0 && r.body !== null) {
      process.stdout.write(String(r.body));
      if (!String(r.body).endsWith("\n")) out("");
    }
    if (Number(r.status || 0) >= 400) {
      err(`HTTP ${r.status}`);
      return 1;
    }
    return 0;
  }
  if (cmd === "audit") {
    if (!rest.length || rest[0] === "tail" || rest[0] === "--tail") {
      let n = 20;
      for (const a of rest.slice(1)) if (/^\d+$/.test(a)) n = Number(a);
      const r = await call("/audit?" + new URLSearchParams({ tail: String(n) }).toString(), void 0, 15e3);
      for (const it of r.items || []) out(JSON.stringify(it));
      return 0;
    }
    if (rest[0] === "verify" || rest[0] === "check") {
      const r = await call("/audit/verify", {}, 3e4);
      out(JSON.stringify(r, null, 2));
      return r.ok ? 0 : 1;
    }
    err("\u7528\u6CD5: kp audit [tail [N]] | kp audit verify");
    return 1;
  }
  if (cmd === "autostart") return await autostart(rest);
  if (cmd === "list" || cmd === "search") {
    const asJson = rest.includes("--json");
    rest = rest.filter((a) => a !== "--json");
    let r;
    if (cmd === "search") {
      if (!rest.length) {
        err("\u7528\u6CD5: kp search <\u5173\u952E\u8BCD>");
        return 1;
      }
      r = await call("/search?" + new URLSearchParams({ q: rest.join(" ") }).toString());
    } else {
      r = await call("/list");
    }
    if (asJson) out(JSON.stringify(r, null, 2));
    else {
      table(r.items || []);
      out();
      out(`\u5171 ${r.count || 0} \u6761`);
    }
    return 0;
  }
  if (cmd === "attachments") {
    if (!rest.length) {
      err("\u7528\u6CD5: kp attachments <\u6761\u76EE>");
      return 1;
    }
    const r = await call("/attachments?entry=" + encodeURIComponent(rest.join(" ")));
    for (const it of r.items || []) out(`${it.name}  (${it.bytes} B)`);
    out(`\u5171 ${r.count || 0} \u4E2A\u9644\u4EF6`);
    return 0;
  }
  if (cmd === "mkdir") {
    if (!rest.length) {
      err("\u7528\u6CD5: kp mkdir <\u5206\u7EC4>");
      return 1;
    }
    out(JSON.stringify(await call("/mkdir", { group: rest.join(" ") }), null, 2));
    return 0;
  }
  if (cmd === "add" || cmd === "edit") {
    const opts = {};
    const positional = [];
    let i = 0;
    while (i < rest.length) {
      const a = rest[i];
      if (a === "--password-stdin") {
        opts.password = await firstLine();
        i++;
      } else if (a === "--ask-password") {
        opts.ask = true;
        i++;
      } else if (["--username", "--url", "--notes", "--title"].includes(a)) {
        if (i + 1 >= rest.length) {
          err(`${a} \u7F3A\u5C11\u503C`);
          return 1;
        }
        opts[a.replace(/^--/, "")] = rest[i + 1];
        i += 2;
      } else {
        positional.push(a);
        i++;
      }
    }
    if (cmd === "add") {
      if (!positional.length) {
        err("\u7528\u6CD5: kp add <\u5206\u7EC4>/<\u6807\u9898> [--username U] [--url U] [--notes N] [--password-stdin]");
        return 1;
      }
      const full = positional.join(" ");
      const idx = full.lastIndexOf("/");
      opts.group = idx >= 0 ? full.slice(0, idx) : "";
      opts.title = idx >= 0 ? full.slice(idx + 1) : full;
      const ask2 = opts.ask;
      delete opts.ask;
      const r = await call("/add", opts);
      out(JSON.stringify(r, null, 2));
      return ask2 ? await askPassword(r.path) : 0;
    }
    if (!positional.length) {
      err("\u7528\u6CD5: kp edit <\u6761\u76EE> [--title T] [--username U] [--url U] [--notes N] [--password-stdin]");
      return 1;
    }
    opts.entry = positional.join(" ");
    const ask = opts.ask;
    delete opts.ask;
    out(JSON.stringify(await call("/edit", opts), null, 2));
    return ask ? await askPassword(opts.entry) : 0;
  }
  if (cmd === "askpw") {
    if (!rest.length) {
      err("\u7528\u6CD5: kp askpw <\u6761\u76EE>");
      return 1;
    }
    return await askPassword(rest.join(" "));
  }
  if (cmd === "attach") {
    if (rest.length < 2) {
      err("\u7528\u6CD5: kp attach <\u6761\u76EE> <\u6587\u4EF6> [--name \u9644\u4EF6\u540D]");
      return 1;
    }
    const payload = { entry: rest[0], path: rest[1] };
    const idx = rest.indexOf("--name");
    if (idx >= 0 && idx + 1 < rest.length) payload.name = rest[idx + 1];
    out(JSON.stringify(await call("/attach", payload), null, 2));
    return 0;
  }
  if (cmd === "index") {
    out(JSON.stringify(await call("/index", {}), null, 2));
    return 0;
  }
  if (cmd === "ssh-list") {
    const r = await call("/ssh-list", void 0, 3e4);
    if (r.count) for (const k of r.keys || []) out(k);
    else out("\uFF08agent \u91CC\u6CA1\u6709\u94A5\u5319\uFF09");
    return 0;
  }
  if (cmd === "ssh-clear") {
    out(JSON.stringify(await call("/ssh-clear", {}, 3e4), null, 2));
    return 0;
  }
  if (cmd === "ssh-load") {
    let att = null;
    const ai = rest.indexOf("--attachment");
    if (ai >= 0) {
      if (ai + 1 >= rest.length) {
        err("\u7528\u6CD5: kp ssh-load <\u6761\u76EE> [--attachment <\u9644\u4EF6\u540D>]");
        return 1;
      }
      att = rest[ai + 1];
      rest = rest.slice(0, ai).concat(rest.slice(ai + 2));
    }
    if (!rest.length) {
      err("\u7528\u6CD5: kp ssh-load <\u6761\u76EE> [--attachment <\u9644\u4EF6\u540D>]");
      return 1;
    }
    const r = await call("/ssh-load", { entry: rest.join(" "), attachment: att }, 12e4);
    out(`\u5DF2\u8F7D\u5165\uFF1A${r.attachment}  \uFF08\u6761\u76EE ${r.entry}\uFF09`);
    for (const k of r.added || []) out("  " + k);
    out(`agent \u73B0\u6709\u94A5\u5319 ${r.total} \u628A\uFF1B\u4E34\u65F6\u6587\u4EF6\u5DF2\u5220\u9664: ${r.tmp_removed}`);
    return 0;
  }
  if (cmd === "ssh") {
    const cfg = readCfg();
    const exe = cfg.ssh && cfg.ssh.ssh || "ssh";
    const args = rest.length && rest[0] === "--" ? rest.slice(1) : rest;
    const r = spawnSync(exe, args, { stdio: "inherit" });
    return r.status ?? 1;
  }
  if (cmd === "exec") {
    const sep = rest.indexOf("--");
    if (sep < 0) {
      err("\u7528\u6CD5: kp exec <\u6761\u76EE> [--stdin-secret] -- <\u547D\u4EE4...>");
      return 1;
    }
    const head = rest.slice(0, sep);
    const tail = rest.slice(sep + 1);
    const useStdin = head.includes("--stdin-secret");
    const headClean = head.filter((a) => a !== "--stdin-secret");
    if (!headClean.length || !tail.length) {
      err("\u7528\u6CD5: kp exec <\u6761\u76EE> [--stdin-secret] -- <\u547D\u4EE4...>");
      return 1;
    }
    const entry = headClean.join(" ");
    const r = await call("/exec", { entry, argv: tail, stdin_secret: useStdin });
    if (r.stdout) process.stdout.write(r.stdout);
    if (r.stderr) process.stderr.write(r.stderr);
    return Number(r.rc ?? 0);
  }
  err(`\u672A\u77E5\u547D\u4EE4: ${cmd}
\u7528 kp --help \u770B\u7528\u6CD5`);
  return 1;
}
main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
}).catch((e) => {
  if (e instanceof ExitError) process.exitCode = e.code;
  else {
    err(String(e?.message || e));
    process.exitCode = 1;
  }
});
