// Shared config/state resolution for the Host plugin and the native broker.
// Pure Node built-ins only: this module is bundled into both lib/index.js and
// lib/broker.js and must never pull in a runtime dependency.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface StateOptions {
  /** Explicit broker config.json path (plugin Config.brokerConfig or --config). */
  explicitConfig?: string;
  /** State directory override (plugin Config.stateDir / KP_STATE_DIR). */
  stateDir?: string;
  /** Package root used for one-time migration of the legacy broker/config.json. */
  packageRoot?: string;
  /** Extra legacy directories that may contain a pre-0.4 broker/config.json. */
  legacyDirs?: string[];
}

export interface ResolvedConfig {
  configPath: string;
  stateDir: string;
  migrated: boolean;
  created: boolean;
}

export function expandVars(input: string): string {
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

export function resolveStateDir(explicit?: string): string {
  const picked = explicit || process.env.KP_STATE_DIR;
  if (picked) return path.resolve(expandVars(picked));
  const base = process.env.LOCALAPPDATA || os.homedir();
  return path.join(base, "kp-broker");
}

/** Base directory for relative config paths (paths_root / KP_WORKSPACE_ROOT / config dir). */
export function configRoot(raw: any, configPath: string): string {
  const base = path.dirname(path.resolve(configPath));
  const pathsRoot = raw && typeof raw.paths_root === "string" ? raw.paths_root.trim() : "";
  if (pathsRoot) return path.resolve(base, expandVars(pathsRoot));
  if (process.env.KP_WORKSPACE_ROOT) return path.resolve(expandVars(process.env.KP_WORKSPACE_ROOT));
  return base;
}

/** Resolve one path-valued config field exactly as the broker loads it. */
export function configPathValue(raw: any, key: string, configPath: string): string | null {
  const value = raw && raw[key];
  if (typeof value !== "string" || !value.trim()) return null;
  const expanded = expandVars(value);
  const absolute = path.isAbsolute(expanded) || /^[A-Za-z]:[\\/]/.test(expanded);
  return absolute ? expanded : path.resolve(configRoot(raw, configPath), expanded);
}

/**
 * Whether a config value denotes a filesystem path rather than a bare command
 * name. `keepassxc_cli: "keepassxc-cli"` must stay a PATH lookup; resolving it
 * against the config directory would point at a file that never exists.
 */
export function isPathLike(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const s = value.trim();
  if (!s) return false;
  return /[\\/]/.test(s) || /^~/.test(s) || /^[%$]/.test(s) || /^[A-Za-z]:/.test(s);
}

export function defaultBrokerConfig(): Record<string, any> {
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
        "-v", "--verbose", "--trace", "--trace-ascii", "--trace-config", "-K", "--config",
        "--libcurl", "-E", "--dump-header", "-L", "--location", "--location-trusted", "-x",
        "--proxy", "--connect-to", "--resolve",
      ],
      denied_substrings: [
        "ProxyCommand", "LocalCommand", "PermitLocalCommand", "KnownHostsCommand", "IdentityAgent",
      ],
      timeout_sec: 60,
    },
    security: {
      idle_lock_minutes: 30,
      // "standard": idle / lock-screen / resume auto-lock as configured below.
      // "dsh_session": unlocked until manual lock, vault switch, or DSH exits
      // (the broker's lifetime is owned by the DSH host process).
      lock_mode: "standard" as "standard" | "dsh_session",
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
      secret_release_entries: [] as string[],
    },
    policy: {
      host_enforcement: "enforce",
      approve_unknown_hosts: true,
      approval_mode: "dsh",
      approval_timeout_sec: 45,
      entry_hosts: {},
      default_allow_hosts: [],
    },
    http: { timeout_sec: 60, max_response_bytes: 2000000 },
  };
}

function safeWriteJson(file: string, data: unknown, mode = 0o600): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { encoding: "utf8", mode });
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    try {
      fs.unlinkSync(tmp);
    } catch {
      /* ignore cleanup failure */
    }
    throw e;
  }
}

/**
 * Locate config.json. For a fresh install the product config lives in the
 * per-user state directory (survives plugin upgrades, never inside the repo).
 * A pre-0.4 install kept it at <package>/broker/config.json; migrate that once.
 */
export function resolveConfig(options: StateOptions = {}): ResolvedConfig {
  const stateDir = resolveStateDir(options.stateDir);
  const explicit = options.explicitConfig || process.env.KP_BROKER_CONFIG;
  let configPath: string;
  let migrated = false;
  let created = false;
  if (explicit) {
    configPath = path.resolve(expandVars(explicit));
    if (!fs.existsSync(configPath)) throw new Error(`配置文件不存在：${configPath}`);
  } else {
    configPath = path.join(stateDir, "config.json");
    if (!fs.existsSync(configPath)) {
      const legacyCandidates: string[] = [];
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
      // Prefer an in-place package config first; discovered old-version configs
      // are already ordered newest-first by mtime.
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

function discoverLegacyPackageConfigs(packageRoot: string): string[] {
  const found: { file: string; mtime: number }[] = [];
  const seen = new Set<string>();
  const consider = (file: string) => {
    const abs = path.resolve(file);
    if (seen.has(abs)) return;
    seen.add(abs);
    try {
      const st = fs.statSync(abs);
      if (st.isFile()) found.push({ file: abs, mtime: st.mtimeMs });
    } catch {
      /* not present */
    }
  };
  const scanPnpm = (pnpmDir: string) => {
    try {
      for (const name of fs.readdirSync(pnpmDir)) {
        if (!/^dsh-credential-bridge@/i.test(name)) continue;
        consider(path.join(pnpmDir, name, "node_modules", "dsh-credential-bridge", "broker", "config.json"));
      }
    } catch {
      /* not a directory */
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
      /* permission or missing */
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return found.sort((a, b) => b.mtime - a.mtime).map((x) => x.file);
}

/**
 * Copy a pre-0.4 config into the new state dir, freezing relative path fields
 * against the OLD config's base directory before the move. Without this a
 * legacy `database: "../vault.kdbx"` or `paths_root: ".."` would resolve
 * against `%LOCALAPPDATA%/kp-broker` and open the wrong file.
 */
export function migrateLegacyConfigFile(legacyFile: string, targetFile: string): void {
  let raw: any;
  try {
    raw = JSON.parse(fs.readFileSync(legacyFile, "utf8"));
  } catch {
    // Preserve an unreadable legacy file verbatim; the broker will surface the parse error.
    fs.copyFileSync(legacyFile, targetFile);
    try {
      fs.chmodSync(targetFile, 0o600);
    } catch {
      /* best effort */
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
  // Known path fields are now absolute; drop the legacy base so future
  // relative edits are interpreted against the new config directory.
  delete raw.paths_root;
  safeWriteJson(targetFile, raw);
  try {
    fs.chmodSync(targetFile, 0o600);
  } catch {
    /* best effort */
  }
}

export function readJsonFile(file: string): any | null {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

/** Backup to <file>.bak and atomically replace the JSON file. */
export function atomicWriteConfig(file: string, data: unknown): void {
  try {
    if (fs.existsSync(file)) fs.copyFileSync(file, `${file}.bak`);
  } catch {
    /* backup is best effort */
  }
  safeWriteJson(file, data);
}

export function normalizeVaultPath(raw: string, baseDir?: string): string {
  const input = String(raw ?? "").trim();
  if (!input) throw new Error("请填写凭证库文件路径");
  const expanded = expandVars(input);
  let abs: string;
  if (!path.isAbsolute(expanded)) {
    if (!baseDir) throw new Error("凭证库请填写绝对路径（例如 E:\\保险箱\\密码.kdbx）");
    abs = path.resolve(baseDir, expanded);
  } else {
    abs = path.resolve(expanded);
  }
  return abs;
}

/** Validate a human-entered KeePassXC database path; returns the normalised path. */
export function validateVaultPath(raw: string, baseDir?: string): string {
  const abs = normalizeVaultPath(raw, baseDir);
  const ext = path.extname(abs).toLowerCase();
  if (ext !== ".kdbx" && ext !== ".kdb4") {
    throw new Error("请选择 KeePassXC 凭证库文件（.kdbx / .kdb4）");
  }
  let st: fs.Stats;
  try {
    st = fs.statSync(abs);
  } catch {
    throw new Error(`找不到凭证库文件：${abs}`);
  }
  if (!st.isFile()) throw new Error(`不是文件：${abs}`);
  if (st.size <= 0) throw new Error(`凭证库文件为空：${abs}`);
  return abs;
}

/** DPAPI additional entropy, byte-compatible with pre-0.4 kp-broker. */
export function dpapiEntropy(dbPath: string): Buffer {
  const abs = path.resolve(dbPath);
  const norm = process.platform === "win32" ? abs.toLowerCase() : abs;
  return Buffer.from("kp-broker:" + norm, "utf8");
}

export function nodePackageRoot(importMetaUrl: string): string {
  // lib/<bundle>.js -> package root. Tests that need a root pass it explicitly.
  return path.resolve(path.dirname(fileURLToPath(importMetaUrl)), "..");
}
