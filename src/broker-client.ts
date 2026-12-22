import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  atomicWriteConfig,
  configPathValue,
  configRoot,
  expandVars,
  normalizeVaultPath,
  readJsonFile as readConfigJson,
  resolveConfig,
  resolveStateDir,
  validateVaultPath,
} from "./shared/state";

/** Plugin row config (all optional; environment variables are fallbacks). */
export interface BridgePluginConfig {
  /** Deprecated pre-0.4: directory that may contain legacy config.json. */
  brokerDir?: string;
  brokerConfig?: string;
  stateDir?: string;
  /** Deprecated pre-0.4 Python interpreter setting; ignored by the Node engine. */
  python?: string;
  port?: number;
  /** Deprecated pre-0.4 database override; migrated once into broker config. */
  database?: string;
}

export interface BrokerCall {
  /** HTTP status from the broker; 0 when the request never got a reply. */
  status: number;
  json: any;
  error?: string;
  offline?: boolean;
  /** True when the caller's AbortSignal cancelled this request. */
  aborted?: boolean;
}

export interface BridgePaths {
  configPath: string;
  stateDir: string;
  brokerScript: string;
  configError?: string;
}

const PACKAGE_ROOT = (() => {
  try {
    return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  } catch {
    return process.cwd();
  }
})();

const BROKER_ENGINE_VERSION = "3.2.0";

/**
 * Remove the legacy Windows startup shortcut. From 0.7.0 the broker is owned
 * by the DSH host process, so a login-time standalone broker must not linger.
 * Returns true when a shortcut was removed.
 */
export function retireLegacyAutostart(): boolean {
  if (process.platform !== "win32") return false;
  try {
    const appData = process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming");
    const lnk = path.join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "KP-Broker.lnk");
    if (!fs.existsSync(lnk)) return false;
    fs.unlinkSync(lnk);
    return true;
  } catch {
    return false;
  }
}

interface ManagedBrokerState {
  /** Live child handles owned by this DSH process (survive plugin HMR). */
  children: Map<string, ReturnType<typeof spawn>>;
  /** In-flight starts keyed by state dir + address, to avoid double spawns. */
  starts: Map<string, Promise<any>>;
}

const MANAGED_STATE_KEY = Symbol.for("dsh-credential-bridge.managed-broker-state.v1");
function managedBrokerState(): ManagedBrokerState {
  const g = globalThis as any;
  if (!g[MANAGED_STATE_KEY]) g[MANAGED_STATE_KEY] = { children: new Map(), starts: new Map() };
  return g[MANAGED_STATE_KEY] as ManagedBrokerState;
}

export function resolvePaths(cfg: BridgePluginConfig = {}): BridgePaths {
  const stateDir = resolveStateDir(cfg.stateDir);
  const brokerScript = path.join(PACKAGE_ROOT, "lib", "broker.js");
  try {
    // Migrate the pre-0.4 <package>/broker/config.json once into the per-user
    // state directory; for a fresh install create the default config.json.
    const resolved = resolveConfig({
      explicitConfig: cfg.brokerConfig,
      stateDir: cfg.stateDir,
      packageRoot: PACKAGE_ROOT,
      legacyDirs: cfg.brokerDir ? [cfg.brokerDir] : [],
    });
    migrateLegacyPluginDatabase(cfg, resolved.configPath, resolved.stateDir);
    return { configPath: resolved.configPath, stateDir: resolved.stateDir, brokerScript };
  } catch (e: any) {
    const explicit = cfg.brokerConfig || process.env.KP_BROKER_CONFIG;
    const configPath = explicit
      ? path.resolve(expandVars(explicit))
      : path.join(stateDir, "config.json");
    return { configPath, stateDir, brokerScript, configError: String(e?.message || e) };
  }
}

/**
 * Pre-0.4 plugin Config had `database` as a runtime override. Migrate a
 * non-empty legacy value into broker config exactly once, then ignore the old
 * field so the new Overview vault-path editor is authoritative.
 */
function migrateLegacyPluginDatabase(cfg: BridgePluginConfig, configPath: string, stateDir: string): void {
  if (typeof cfg.database !== "string" || !cfg.database.trim()) return;
  const marker = path.join(stateDir, "legacy-plugin-database.migrated");
  if (fs.existsSync(marker)) return;
  const raw = readJsonFile(configPath);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return;
  try {
    const base = cfg.brokerDir ? path.resolve(expandVars(cfg.brokerDir)) : path.dirname(configPath);
    const next = normalizeVaultPath(cfg.database, base);
    if (raw.database !== next) {
      raw.database = next;
      atomicWriteConfig(configPath, raw);
    }
    fs.mkdirSync(stateDir, { recursive: true });
    fs.writeFileSync(marker, new Date().toISOString() + "\n", "utf8");
  } catch {
    /* leave the old override for a later attempt if migration cannot be written */
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function portListening(host: string, port: number, timeoutMs = 500): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    const socket = net.connect({ host, port });
    const finish = (value: boolean) => {
      if (done) return;
      done = true;
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
      resolve(value);
    };
    socket.setTimeout(timeoutMs, () => finish(true));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

function readJsonFile(file: string): any | null {
  return readConfigJson(file);
}

function fileStat(file: string): { exists: boolean; mtime?: number; size?: number } {
  try {
    const st = fs.statSync(file);
    return { exists: st.isFile(), mtime: st.mtimeMs, size: st.size };
  } catch {
    return { exists: false };
  }
}

interface PolicyView {
  hostEnforcement: "off" | "enforce";
  approveUnknownHosts: boolean;
  approvalMode: "dsh" | "tk";
  approvalTimeoutSec: number;
  idleLockMinutes: number;
  entryHosts: Record<string, string[]>;
  defaultAllowHosts: string[];
  lockOnLockScreen: boolean;
  lockOnResume: boolean;
  autoUnlock: boolean;
  requireHello: boolean;
  lockMode: "standard" | "dsh_session";
}

const DEFAULT_POLICY: PolicyView = {
  hostEnforcement: "off",
  approveUnknownHosts: false,
  approvalMode: "tk",
  approvalTimeoutSec: 45,
  idleLockMinutes: 30,
  entryHosts: {},
  defaultAllowHosts: [],
  lockOnLockScreen: false,
  lockOnResume: false,
  autoUnlock: true,
  requireHello: false,
  lockMode: "standard",
};

function policyFromRaw(raw: any): PolicyView {
  const pol = raw?.policy && typeof raw.policy === "object" ? raw.policy : {};
  const sec = raw?.security && typeof raw.security === "object" ? raw.security : {};
  const rawEntryHosts = pol.entry_hosts && typeof pol.entry_hosts === "object" ? pol.entry_hosts : {};
  const entryHosts: Record<string, string[]> = {};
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
    lockMode: sec.lock_mode === "dsh_session" ? "dsh_session" : "standard",
  };
}

function policyFromBroker(raw: any): PolicyView {
  const p = raw?.policy && typeof raw.policy === "object" ? raw.policy : {};
  const s = raw?.security && typeof raw.security === "object" ? raw.security : {};
  return {
    hostEnforcement: p.host_enforcement === "enforce" || p.hostEnforcement === "enforce" ? "enforce" : "off",
    approveUnknownHosts: p.approve_unknown_hosts === true || p.approveUnknownHosts === true,
    approvalMode: p.approval_mode === "dsh" || p.approvalMode === "dsh" ? "dsh" : "tk",
    approvalTimeoutSec: Number(p.approval_timeout_sec ?? p.approvalTimeoutSec) || 45,
    idleLockMinutes: Number(s.idle_lock_minutes ?? s.idleLockMinutes ?? p.idleLockMinutes) || 0,
    entryHosts: p.entry_hosts && typeof p.entry_hosts === "object" ? p.entry_hosts : p.entryHosts || {},
    defaultAllowHosts: Array.isArray(p.default_allow_hosts)
      ? p.default_allow_hosts
      : Array.isArray(p.defaultAllowHosts)
        ? p.defaultAllowHosts
        : [],
    lockOnLockScreen: s.lock_on_lock_screen === true || s.lockOnLockScreen === true,
    lockOnResume: s.lock_on_resume === true || s.lockOnResume === true,
    autoUnlock: s.auto_unlock !== false && s.autoUnlock !== false,
    requireHello: s.require_hello === true || s.requireHello === true,
    lockMode: s.lock_mode === "dsh_session" || s.lockMode === "dsh_session" ? "dsh_session" : "standard",
  };
}

/** Options accepted by POST /policy; snake_case keys on purpose (broker config). */
export interface PolicyPatch {
  host_enforcement?: "off" | "enforce";
  approve_unknown_hosts?: boolean;
  approval_mode?: "tk" | "dsh";
  approval_timeout_sec?: number;
  idle_lock_minutes?: number;
  entry_hosts?: Record<string, string[]>;
  default_allow_hosts?: string[];
  lock_on_lock_screen?: boolean;
  lock_on_resume?: boolean;
  lock_mode?: "standard" | "dsh_session";
}

/**
 * Thin HTTP client for the bundled Node broker (127.0.0.1 only, loopback, no proxy lookup).
 * It never returns a password by itself: every value comes from a broker API that is
 * already redacted / usage-only.
 */
export class BrokerClient {
  constructor(
    private readonly cfg: BridgePluginConfig = {},
    /** Host creates the client with managedByDsh=true: broker follows DSH lifetime. */
    private readonly options: { managedByDsh?: boolean } = {},
  ) {}

  paths(): BridgePaths {
    return resolvePaths(this.cfg);
  }

  address(): { host: string; port: number } {
    let host = "127.0.0.1";
    let port = 18765;
    const raw = readJsonFile(this.paths().configPath);
    if (raw && typeof raw === "object") {
      if (typeof raw.host === "string" && raw.host) host = raw.host;
      if (Number(raw.port)) port = Number(raw.port);
    }
    if (Number(this.cfg.port)) port = Number(this.cfg.port);
    if (process.env.KP_HOST) host = process.env.KP_HOST;
    if (process.env.KP_PORT) port = Number(process.env.KP_PORT) || port;
    return { host, port };
  }

  private token(): string | null {
    try {
      const t = fs.readFileSync(path.join(this.paths().stateDir, "token"), "utf8").trim();
      return t || null;
    } catch {
      return null;
    }
  }

  async call(
    method: "GET" | "POST",
    apiPath: string,
    body?: unknown,
    timeoutMs = 30_000,
    signal?: AbortSignal,
  ): Promise<BrokerCall> {
    const { host, port } = this.address();
    const token = this.token();
    if (!token) {
      return { status: 0, json: null, offline: true, error: "broker 尚未启动（找不到 token 文件）" };
    }
    if (signal?.aborted) {
      return { status: 0, json: null, aborted: true, error: "请求已取消" };
    }
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body), "utf8");
    return await new Promise<BrokerCall>((resolve) => {
      let settled = false;
      let onAbort: (() => void) | undefined;
      const finish = (r: BrokerCall) => {
        if (!settled) {
          settled = true;
          if (onAbort) signal?.removeEventListener("abort", onAbort);
          resolve(r);
        }
      };
      const headers: Record<string, string> = { Authorization: "Bearer " + token };
      if (payload) {
        headers["Content-Type"] = "application/json; charset=utf-8";
        headers["Content-Length"] = String(payload.length);
      }
      const req = http.request({ host, port, path: apiPath, method, headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        const incomplete = (error: string) =>
          finish({ status: 0, json: null, error });
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json: any = null;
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
        // A broker killed mid-response must never leave this promise pending.
        // `error`/`aborted` cover Node versions where only those fire; `close`
        // with `res.complete === false` is the final safety net.
        res.on("aborted", () => incomplete("broker 响应被中止（连接提前关闭）"));
        res.on("error", (e: Error) => incomplete("broker 响应中断：" + String(e?.message || e)));
        res.on("close", () => {
          if (!res.complete) incomplete("broker 响应不完整（连接提前关闭）");
        });
      });
      onAbort = () => {
        // Destroying the socket is forwarded to the broker; the server aborts
        // its /exec or /http work when the client closes the connection.
        try {
          req.destroy(Object.assign(new Error("请求已取消"), { name: "AbortError" }));
        } catch {
          /* ignore */
        }
        finish({ status: 0, json: null, aborted: true, error: "请求已取消" });
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) onAbort();
      req.setTimeout(timeoutMs, () => req.destroy(new Error("broker 请求超时")));
      req.on("error", (e: NodeJS.ErrnoException) => {
        const refused = e?.code === "ECONNREFUSED" || e?.code === "ECONNRESET";
        finish({
          status: 0,
          json: null,
          offline: refused,
          error: refused ? "broker 未运行（连接被拒绝）" : String(e?.message || e),
        });
      });
      if (payload) req.write(payload);
      req.end();
    });
  }

  async health(signal?: AbortSignal): Promise<BrokerCall> {
    return await this.call("GET", "/health", undefined, 5000, signal);
  }

  private configPolicy(): PolicyView {
    return policyFromRaw(readJsonFile(this.paths().configPath));
  }

  private configDatabase(raw: any, p: BridgePaths): string | null {
    return configPathValue(raw, "database", p.configPath);
  }

  /** What the panel shows: broker health + live policy + pending approvals. */
  async status(signal?: AbortSignal): Promise<any> {
    const r = await this.health(signal);
    const online = r.status === 200 && r.json?.ok === true;
    const p = this.paths();
    let policy = this.configPolicy();
    let grants: any[] = [];
    let pendingApprovals = 0;
    if (online) {
      // Ask the broker for policy + pending approvals in parallel: the panel
      // polls status every few seconds, so three sequential round-trips per
      // poll would add needless latency and load.
      const [pr, ap] = await Promise.all([
        this.call("GET", "/policy", undefined, 4000, signal),
        this.call("GET", "/approvals", undefined, 4000, signal),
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
    const serviceDatabase = this.configDatabase(readJsonFile(p.configPath), p);
    return {
      ok: true,
      online,
      aborted: r.aborted === true,
      health: online ? r.json : null,
      error: online ? undefined : r.error || "broker 未运行",
      policy,
      grants,
      pendingApprovals,
      service: {
        engine: "node",
        engineReady: fs.existsSync(p.brokerScript),
        needsRestart: online && r.json?.version !== BROKER_ENGINE_VERSION,
        configExists: fs.existsSync(p.configPath) && !p.configError,
        configError: p.configError,
        stateDir: p.stateDir,
        tokenExists: !!this.token(),
        database: serviceDatabase,
        databaseExists: serviceDatabase ? fs.existsSync(serviceDatabase) : false,
      },
    };
  }

  async entries(query = "", limit = 500): Promise<BrokerCall> {
    const q = query.trim();
    const apiPath = q
      ? "/search?q=" + encodeURIComponent(q)
      : "/list";
    const r = await this.call("GET", apiPath, undefined, 30_000);
    if (r.status === 200 && Array.isArray(r.json?.items) && r.json.items.length > limit) {
      r.json = { ...r.json, items: r.json.items.slice(0, limit), truncated: true };
    }
    return r;
  }

  async savePolicy(patch: PolicyPatch): Promise<BrokerCall> {
    return await this.call("POST", "/policy", patch, 15_000);
  }

  async approvals(): Promise<BrokerCall> {
    return await this.call("GET", "/approvals", undefined, 10_000);
  }

  async revokeGrant(entry: string, host: string, action?: string): Promise<BrokerCall> {
    return await this.call("POST", "/grants/revoke", { entry, host, action: action || "" }, 10_000);
  }

  /** Facts for the self-check drawer; never includes tokens, passwords or keys. */
  async diagnostics(): Promise<any> {
    const p = this.paths();
    const h = await this.health();
    const online = h.status === 200 && h.json?.ok === true;
    const raw = readJsonFile(p.configPath);
    const token = fileStat(path.join(p.stateDir, "token"));
    const master = fileStat(path.join(p.stateDir, "master.dpapi"));
    const database: string | null =
      (online && typeof h.json?.database === "string" && h.json.database) ||
      this.configDatabase(raw, p);
    let audit: any = null;
    if (online && token.exists) {
      const ar = await this.call("POST", "/audit/verify", {}, 30_000);
      audit = ar.status === 200 ? ar.json : { ok: false, error: ar.error || `HTTP ${ar.status}` };
    }
    return {
      ok: true,
      online,
      health: online ? h.json : null,
      error: online ? undefined : h.error || "broker 未运行",
      paths: {
        configPath: p.configPath,
        configExists: fs.existsSync(p.configPath) && !p.configError,
        stateDir: p.stateDir,
        tokenExists: token.exists,
        tokenMtime: token.mtime || null,
        masterDpapiExists: master.exists,
        masterDpapiMtime: master.mtime || null,
        database,
        databaseExists: database ? fs.existsSync(database) : false,
      },
      port: this.address().port,
      audit,
    };
  }

  /**
   * Change the KeePassXC vault file path. Online: the broker validates, writes
   * config.json atomically (with .bak), rebuilds locked and drops the old
   * DPAPI binding. Offline: the host writes the config so the next start uses
   * the new path. The master password is never involved or exposed here.
   */
  async setDatabase(rawPath: string): Promise<Record<string, any>> {
    const p = this.paths();
    if (p.configError) return { ok: false, error: p.configError };
    const label = String(rawPath ?? "").trim();
    if (!label) return { ok: false, error: "请填写凭证库文件路径" };
    if (!fs.existsSync(p.brokerScript)) return { ok: false, error: "内置 broker 文件缺失，请重新安装插件" };
    const r = await this.call("POST", "/database", { database: label }, 15_000);
    if (r.status === 200 && r.json?.ok) return { ok: true, ...r.json };
    if (!r.offline) {
      if (r.status === 404) {
        return {
          ok: false,
          error: "当前运行的 broker 版本较旧，还不支持在面板里切换凭证库。请到「自检」点「重启 broker」升级到内置 Node 引擎后再试。",
        };
      }
      return { ok: false, error: r.error || "切换凭证库失败" };
    }
    // Offline is only safe when nothing is actually listening on the port. A
    // missing token with a live listener means stateDir/port mismatch: refuse
    // instead of writing behind a running broker's back.
    const { host, port } = this.address();
    if (await portListening(host, port, 500)) {
      return {
        ok: false,
        error: "检测到 broker 端口仍在监听，但当前找不到匹配的本机 token。请先重启或停止 broker，再切换凭证库路径。",
      };
    }
    // Broker is not running: validate here and persist for the next start.
    let next: string;
    const raw = readJsonFile(p.configPath);
    try {
      next = validateVaultPath(label, configRoot(raw, p.configPath));
    } catch (e: any) {
      return { ok: false, error: String(e?.message || e) };
    }
    try {
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ok: false, error: "配置文件无法读取" };
      raw.database = next;
      atomicWriteConfig(p.configPath, raw);
      const masterFile = path.join(p.stateDir, "master.dpapi");
      try {
        if (fs.existsSync(masterFile)) fs.unlinkSync(masterFile);
      } catch {
        /* stale blob is also rejected by path-bound entropy */
      }
    } catch (e: any) {
      return { ok: false, error: `保存配置失败：${String(e?.message || e)}` };
    }
    return {
      ok: true,
      applied: false,
      restartRequired: true,
      vaultChanged: true,
      locked: true,
      database: next,
      remembered: false,
    };
  }

  /**
   * Node runtimes that can execute the bundled broker. Inside the Electron
   * host, process.execPath + ELECTRON_RUN_AS_NODE is tried first; a PATH node
   * is the portable fallback if the host disabled that fuse.
   */
  private nodeRuntimeCandidates(): { command: string; env: NodeJS.ProcessEnv }[] {
    const out: { command: string; env: NodeJS.ProcessEnv }[] = [];
    const seen = new Set<string>();
    const add = (command: string, extraEnv: Record<string, string>) => {
      if (!command) return;
      const key = command.toLowerCase() + "|" + JSON.stringify(extraEnv);
      if (seen.has(key)) return;
      if (path.isAbsolute(command) && !fs.existsSync(command)) return;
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
          if (value && !/windowsapps/i.test(value) && fs.existsSync(value)) add(value, {});
        }
      } catch {
        /* no system Node on PATH */
      }
    } else {
      for (const p of ["/usr/local/bin/node", "/usr/bin/node", "/opt/homebrew/bin/node"]) add(p, {});
      try {
        const text = execFileSync("which", ["node"], { encoding: "utf8", timeout: 2000 });
        const value = text.trim();
        if (value && fs.existsSync(value)) add(value, {});
      } catch {
        /* no system Node on PATH */
      }
    }
    return out;
  }

  private managedKey(): string {
    const p = this.paths();
    const { host, port } = this.address();
    return `${p.stateDir.toLowerCase()}|${host}|${port}`;
  }

  /**
   * Stop a standalone / older broker so a DSH-owned one can take the port.
   * Never kills a broker owned by a different live DSH process.
   */
  private async stopExistingForManaged(): Promise<string | null> {
    await this.call("POST", "/shutdown", {}, 5000);
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      await sleep(250);
      const h = await this.health();
      if (!(h.status === 200 && h.json?.ok === true)) return null;
    }
    return "检测到旧 broker 进程仍在运行，未能自动切换为随 DSH 启停；请先停止旧 broker 后重试。";
  }

  /**
   * Spawn the bundled Node broker and wait until /health answers. Never unlocks.
   * With `managedByDsh`, the broker is a non-detached child holding an IPC
   * channel: it exits by itself when the DSH host process goes away. A second
   * call in the same DSH process adopts the live broker instead of respawning.
   */
  async startBroker(): Promise<{ ok: boolean; online: boolean; locked?: boolean; error?: string }> {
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

  private async startBrokerNow(): Promise<{ ok: boolean; online: boolean; locked?: boolean; error?: string }> {
    const p = this.paths();
    const managed = this.options.managedByDsh === true;
    if (p.configError) return { ok: false, online: false, error: p.configError };
    if (!fs.existsSync(p.brokerScript)) {
      return { ok: false, online: false, error: "内置 broker 文件缺失，请重新安装插件" };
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
          error: `检测到旧版 broker 仍在运行（v${existing.json.version || "?"}）。请到「自检」点「重启 broker」切换到内置 Node 引擎。`,
        };
      }
      const isManaged = existing.json.managed === true;
      const ownerPid = typeof existing.json.owner_pid === "number" ? existing.json.owner_pid : null;
      if (isManaged && ownerPid !== null && ownerPid !== process.pid) {
        return {
          ok: false,
          online: true,
          error: `凭证桥正由另一个 DSH 进程（PID ${ownerPid}）托管；本进程不会抢占它。请关闭另一个 DSH 后重试。`,
        };
      }
      if (existing.json.version === BROKER_ENGINE_VERSION && isManaged && ownerPid === process.pid) {
        return { ok: true, online: true, locked: existing.json.locked === true };
      }
      // Standalone legacy broker (login autostart / old version / manual run) or
      // an older broker owned by this same DSH process: shut it down and replace
      // with a broker whose lifetime follows this DSH process.
      const failed = await this.stopExistingForManaged();
      if (failed) return { ok: false, online: true, error: failed };
    }
    const runtimes = this.nodeRuntimeCandidates();
    if (!runtimes.length) {
      return { ok: false, online: false, error: "找不到可运行内置 broker 的 Node 运行时" };
    }
    const { port } = this.address();
    const args = [
      p.brokerScript, "--config", p.configPath, "--state-dir", p.stateDir, "--port", String(port),
    ];
    const overallDeadline = Date.now() + 16_000;
    let lastErr = "";
    for (let idx = 0; idx < runtimes.length; idx++) {
      const rt = runtimes[idx];
      const isLast = idx === runtimes.length - 1;
      let logFd: number | null = null;
      let child: ReturnType<typeof spawn> | null = null;
      let spawnErr: string | undefined;
      try {
        fs.mkdirSync(p.stateDir, { recursive: true });
        logFd = fs.openSync(path.join(p.stateDir, "broker.log"), "a");
        child = spawn(rt.command, args, {
          cwd: PACKAGE_ROOT,
          detached: !managed,
          stdio: (managed ? ["ignore", logFd, logFd, "ipc"] : ["ignore", logFd, logFd]) as any,
          windowsHide: true,
          env: {
            ...rt.env,
            KP_STATE_DIR: p.stateDir,
            ...(managed ? { KP_DSH_OWNED: "1", KP_OWNER_PID: String(process.pid) } : {}),
          },
        });
        child.on("error", (e: Error) => {
          spawnErr = String(e?.message || e);
        });
      } catch (e: any) {
        lastErr = `无法启动内置 broker（${rt.command}）：${String(e?.message || e)}`;
        continue;
      } finally {
        if (logFd !== null) {
          try {
            fs.closeSync(logFd);
          } catch {
            /* ignore */
          }
        }
      }
      let exited = false;
      let exitCode: number | null = null;
      child.once("exit", (c) => {
        exited = true;
        exitCode = c;
      });
      // Give the Electron-as-Node attempt a short window; if it exits or does
      // not listen, fall back to the next runtime candidate.
      const attemptDeadline = isLast ? overallDeadline : Math.min(overallDeadline, Date.now() + 6000);
      while (Date.now() < attemptDeadline) {
        await sleep(350);
        if (spawnErr) break;
        if (exited) break;
        const h = await this.health();
        if (h.status === 200 && h.json?.ok === true) {
          if (managed) {
            // Must be the managed broker owned by this exact DSH process.
            if (h.json.managed !== true || h.json.owner_pid !== process.pid) continue;
            const key = this.managedKey();
            const children = managedBrokerState().children;
            children.set(key, child);
            child.once("exit", () => {
              if (children.get(key) === child) children.delete(key);
            });
            try {
              child.unref();
              (child as any).channel?.unref?.();
            } catch {
              /* best effort: unref just lets DSH exit without waiting for the child */
            }
          } else {
            child.unref();
          }
          return { ok: true, online: true, locked: h.json.locked === true };
        }
      }
      if (spawnErr) lastErr = `无法启动内置 broker（${rt.command}）：${spawnErr}`;
      else if (exited) lastErr = `内置 broker 运行时退出（${rt.command}，code=${exitCode}）`;
      else lastErr = `内置 broker 在该运行时下未就绪（${rt.command}）`;
      if (!exited) {
        try {
          child.kill();
        } catch {
          /* ignore */
        }
      }
      if (Date.now() >= overallDeadline) break;
    }
    return {
      ok: false,
      online: false,
      error: `broker 启动失败：${lastErr || "超时"}（查看 ${path.join(p.stateDir, "broker.log")}）`,
    };
  }

  /** Gracefully stop the broker via /shutdown and start it again. */
  async restartBroker(): Promise<{ ok: boolean; online: boolean; locked?: boolean; error?: string }> {
    const h = await this.health();
    if (
      this.options.managedByDsh === true &&
      h.status === 200 &&
      h.json?.ok === true &&
      h.json?.managed === true &&
      typeof h.json?.owner_pid === "number" &&
      h.json.owner_pid !== process.pid
    ) {
      return {
        ok: false,
        online: true,
        error: `凭证桥正由另一个 DSH 进程（PID ${h.json.owner_pid}）托管；本进程不会重启它。请关闭另一个 DSH 后重试。`,
      };
    }
    if (h.status === 200 && h.json?.ok === true) {
      await this.call("POST", "/shutdown", {}, 5000);
      const deadline = Date.now() + 8000;
      while (Date.now() < deadline) {
        await sleep(300);
        const again = await this.health();
        if (!(again.status === 200 && again.json?.ok === true)) break;
      }
      const still = await this.health();
      if (still.status === 200 && still.json?.ok === true) {
        return { ok: false, online: true, error: "broker 未能在 8 秒内停止，请稍后重试或手动结束进程。" };
      }
    }
    return await this.startBroker();
  }
}
