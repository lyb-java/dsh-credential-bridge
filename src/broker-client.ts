import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

/** Plugin row config (all optional; environment variables are fallbacks). */
export interface BridgePluginConfig {
  brokerDir?: string;
  brokerConfig?: string;
  stateDir?: string;
  python?: string;
  port?: number;
  /** Override the vault path passed to the broker (`--database`). */
  database?: string;
}

export interface BrokerCall {
  /** HTTP status from the broker; 0 when the request never got a reply. */
  status: number;
  json: any;
  error?: string;
  offline?: boolean;
}

export interface BridgePaths {
  brokerDir: string;
  configPath: string;
  stateDir: string;
  brokerScript: string;
}

const PACKAGE_ROOT = (() => {
  try {
    return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  } catch {
    return process.cwd();
  }
})();

/** Default layout of this repository: <package root>/broker/kp-broker.py. */
const DEFAULT_BROKER_DIR = path.join(PACKAGE_ROOT, "broker");

export function resolvePaths(cfg: BridgePluginConfig = {}): BridgePaths {
  const brokerDir = cfg.brokerDir || process.env.KP_BROKER_DIR || DEFAULT_BROKER_DIR;
  const configPath = cfg.brokerConfig || process.env.KP_BROKER_CONFIG || path.join(brokerDir, "config.json");
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  const stateDir = cfg.stateDir || process.env.KP_STATE_DIR || path.join(localAppData, "kp-broker");
  return { brokerDir, configPath, stateDir, brokerScript: path.join(brokerDir, "kp-broker.py") };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function readJsonFile(file: string): any | null {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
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
}

/**
 * Thin HTTP client for the local Python broker (127.0.0.1 only, loopback, no proxy lookup).
 * It never returns a password by itself: every value comes from a broker API that is
 * already redacted / usage-only.
 */
export class BrokerClient {
  constructor(private readonly cfg: BridgePluginConfig = {}) {}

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

  async call(method: "GET" | "POST", apiPath: string, body?: unknown, timeoutMs = 30_000): Promise<BrokerCall> {
    const { host, port } = this.address();
    const token = this.token();
    if (!token) {
      return { status: 0, json: null, offline: true, error: "broker 尚未启动（找不到 token 文件）" };
    }
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body), "utf8");
    return await new Promise<BrokerCall>((resolve) => {
      let settled = false;
      const finish = (r: BrokerCall) => {
        if (!settled) {
          settled = true;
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
      });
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

  async health(): Promise<BrokerCall> {
    return await this.call("GET", "/health", undefined, 5000);
  }

  private configPolicy(): PolicyView {
    return policyFromRaw(readJsonFile(this.paths().configPath));
  }

  /** What the panel shows: broker health + live policy + pending approvals. */
  async status(): Promise<any> {
    const r = await this.health();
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
        this.call("GET", "/policy", undefined, 4000),
        this.call("GET", "/approvals", undefined, 4000),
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
    return {
      ok: true,
      online,
      health: online ? r.json : null,
      error: online ? undefined : r.error || "broker 未运行",
      policy,
      grants,
      pendingApprovals,
      service: {
        brokerDir: p.brokerDir,
        brokerScriptExists: fs.existsSync(p.brokerScript),
        configExists: fs.existsSync(p.configPath),
        stateDir: p.stateDir,
        tokenExists: !!this.token(),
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
    const database: string | null = (online && typeof h.json?.database === "string" && h.json.database) ||
      (typeof raw?.database === "string" ? raw.database : null);
    let audit: any = null;
    if (online && token.exists) {
      const ar = await this.call("POST", "/audit/verify", {}, 30_000);
      audit = ar.status === 200 ? ar.json : { ok: false, error: ar.error || `HTTP ${ar.status}` };
    }
    const python = this.resolvePython();
    return {
      ok: true,
      online,
      health: online ? h.json : null,
      error: online ? undefined : h.error || "broker 未运行",
      paths: {
        brokerDir: p.brokerDir,
        brokerScript: p.brokerScript,
        brokerScriptExists: fs.existsSync(p.brokerScript),
        configPath: p.configPath,
        configExists: fs.existsSync(p.configPath),
        stateDir: p.stateDir,
        tokenExists: token.exists,
        tokenMtime: token.mtime || null,
        masterDpapiExists: master.exists,
        masterDpapiMtime: master.mtime || null,
        database,
        databaseExists: database ? fs.existsSync(database) : false,
      },
      python: python.command,
      pythonAvailable: python.available,
      port: this.address().port,
      audit,
    };
  }

  /** Candidate Python interpreters, most specific first. */
  private pythonCandidates(): string[] {
    const out: string[] = [];
    const add = (x: unknown) => {
      if (typeof x === "string" && x.trim() && !out.includes(x.trim())) out.push(x.trim());
    };
    add(this.cfg.python);
    add(process.env.KP_PYTHON);

    const isWin = process.platform === "win32";
    if (isWin) {
      for (const exe of ["pythonw.exe", "python.exe"]) {
        try {
          const text = execFileSync("where.exe", [exe], { encoding: "utf8", timeout: 2500, windowsHide: true });
          for (const line of text.split(/\r?\n/)) {
            const value = line.trim();
            // Skip the Microsoft Store alias stub.
            if (value && !/windowsapps/i.test(value) && fs.existsSync(value)) add(value);
          }
        } catch {
          /* where.exe may not be available */
        }
      }
      try {
        const text = execFileSync("py.exe", ["-0p"], { encoding: "utf8", timeout: 2500, windowsHide: true });
        for (const line of text.split(/\r?\n/)) {
          const m = line.match(/[A-Za-z]:\\.*?python\.exe/i);
          if (!m) continue;
          const exe = m[0];
          const w = exe.replace(/python\.exe$/i, "pythonw.exe");
          if (fs.existsSync(w)) add(w);
          else if (fs.existsSync(exe)) add(exe);
        }
      } catch {
        /* py launcher missing */
      }
      const roots = [
        process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, "Programs", "Python") : "",
        process.env.ProgramFiles ? path.join(process.env.ProgramFiles, "Python") : "",
        process.env.ProgramW6432 ? path.join(process.env.ProgramW6432, "Python") : "",
      ].filter(Boolean);
      for (const root of roots) {
        try {
          for (const name of fs.readdirSync(root)) {
            if (!/^Python\d/i.test(name)) continue;
            const dir = path.join(root, name);
            const w = path.join(dir, "pythonw.exe");
            if (fs.existsSync(w)) add(w);
            else if (fs.existsSync(path.join(dir, "python.exe"))) add(path.join(dir, "python.exe"));
          }
        } catch {
          /* no installations under this root */
        }
      }
      add("pythonw");
      add("python");
    } else {
      for (const p of ["/usr/bin/python3", "/usr/local/bin/python3", "/opt/homebrew/bin/python3"]) {
        if (fs.existsSync(p)) add(p);
      }
      add("python3");
      add("python");
    }
    return out;
  }

  resolvePython(): { command: string; available: boolean } {
    const candidates = this.pythonCandidates();
    const first = candidates[0] || (process.platform === "win32" ? "python" : "python3");
    const isBare = !first.includes("/") && !first.includes("\\");
    return { command: first, available: isBare || fs.existsSync(first) };
  }

  /** Spawn `python kp-broker.py` detached, then wait until /health answers. Never unlocks. */
  async startBroker(): Promise<{ ok: boolean; online: boolean; locked?: boolean; error?: string }> {
    const p = this.paths();
    if (!fs.existsSync(p.brokerScript)) {
      return { ok: false, online: false, error: `找不到 kp-broker.py：${p.brokerScript}` };
    }
    const python = this.resolvePython();
    if (!python.available) {
      return {
        ok: false,
        online: false,
        error:
          "找不到可用的 Python 3 解释器：在插件 config.python 或环境变量 KP_PYTHON 指定 pythonw.exe / python3 绝对路径。",
      };
    }
    const { port } = this.address();
    const args = [p.brokerScript, "--config", p.configPath, "--port", String(port)];
    if (this.cfg.database) args.push("--database", this.cfg.database);
    let spawnError: string | undefined;
    let logFd: number | null = null;
    try {
      fs.mkdirSync(p.stateDir, { recursive: true });
      logFd = fs.openSync(path.join(p.stateDir, "broker.log"), "a");
      const child = spawn(python.command, args, {
        cwd: p.brokerDir,
        detached: true,
        stdio: ["ignore", logFd, logFd],
        windowsHide: true,
      });
      child.on("error", (e: Error) => {
        spawnError = String(e?.message || e);
      });
      child.unref();
    } catch (e: any) {
      return { ok: false, online: false, error: `无法启动 Python：${String(e?.message || e)}` };
    } finally {
      if (logFd !== null) {
        try {
          fs.closeSync(logFd);
        } catch {
          /* ignore */
        }
      }
    }
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      await sleep(400);
      if (spawnError) return { ok: false, online: false, error: `无法启动 Python（${python.command}）：${spawnError}` };
      const h = await this.health();
      if (h.status === 200 && h.json?.ok === true) {
        return { ok: true, online: true, locked: h.json.locked === true };
      }
    }
    return {
      ok: false,
      online: false,
      error: `broker 启动超时（查看 ${path.join(p.stateDir, "broker.log")}）`,
    };
  }

  /** Gracefully stop the broker via /shutdown and start it again. */
  async restartBroker(): Promise<{ ok: boolean; online: boolean; locked?: boolean; error?: string }> {
    const h = await this.health();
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
