import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { AuditLog } from "./audit";
import { ValidationError, VaultLockedError } from "./errors";
import { normHost, urlHost } from "./security";
import { atomicWriteConfig, configRoot, validateVaultPath } from "../shared/state";
import { Vault } from "./vault";
import { dpapiEntropy } from "../shared/state";
import { dpapiProtect, dpapiUnprotect, helloAvailable, helloVerify } from "./win";

export function monoSeconds(): number {
  return Number(process.hrtime.bigint()) / 1e9;
}

export type Approver = (args: {
  entry: string;
  action: string;
  host: string;
  detail: string;
  timeout: number;
  signal?: AbortSignal;
}) => Promise<string>;

interface PendingApproval {
  id: string;
  entry: string;
  action: string;
  host: string;
  detail: string;
  created: number;
  timeout: number;
  decision: string | null;
  finish: (choice: string) => void;
}

function grantKey(entry: string, host: string, action: string): string {
  return JSON.stringify([entry, host, action]);
}

function parseGrantKey(key: string): { entry: string; host: string; action: string } {
  const [entry, host, action] = JSON.parse(key) as [string, string, string];
  return { entry, host, action };
}

export class Broker {
  cfg: any;
  vault: Vault;
  token: string;
  started: number;
  host: string;
  port: number;
  approver?: Approver;
  auditLog: AuditLog;
  stateDir: string;
  masterFile: string;
  grants = new Set<string>();
  pending = new Map<string, PendingApproval>();
  approvalHistory: Record<string, any>[] = [];
  lastActivity = monoSeconds();
  unlockFailures = 0;
  lockoutUntil = 0;
  guardClock: [number, number] | null = null;
  desktopProbe: (() => boolean | null) | null = null;
  onConfigChanged?: () => void;
  /** Set by main when this broker is owned by the DSH host process. */
  owner: { managed: boolean; pid: number | null } = { managed: false, pid: null };

  constructor(cfg: any, vault: Vault, token: string, auditLog: AuditLog, stateDir: string, approver?: Approver) {
    this.cfg = cfg;
    this.vault = vault;
    this.token = token;
    this.auditLog = auditLog;
    this.stateDir = stateDir;
    this.masterFile = path.join(stateDir, "master.dpapi");
    this.started = Date.now() / 1000;
    this.host = String(cfg.host || "127.0.0.1");
    this.port = Number(cfg.port || 18765);
    this.approver = approver;
  }

  /** Append one audit record; returns false when the write failed. */
  audit(rec: Record<string, any>): boolean {
    return this.auditLog.append(rec);
  }

  touch(): void {
    this.lastActivity = monoSeconds();
  }

  autoLockIfIdle(now: number = monoSeconds()): boolean {
    const sec = this.cfg?.security || {};
    // DSH-session mode: stay unlocked for as long as this broker process lives.
    // Process lifetime is owned by the DSH host; manual lock still works.
    if (sec.lock_mode === "dsh_session") return false;
    const minutes = Number(sec.idle_lock_minutes || 0);
    if (!(minutes > 0) || this.vault.isLocked()) return false;
    if (now - this.lastActivity >= minutes * 60) return this.lockNow("idle", { idle_minutes: minutes });
    return false;
  }

  /** Lock and drop derived authority (grants, pending approvals). */
  lockNow(reason: string, extra: Record<string, any> = {}): boolean {
    if (this.vault.isLocked()) return false;
    if (!this.vault.lock()) return false;
    this.grants.clear();
    this.denyAllApprovals();
    this.audit({ action: "auto-lock", reason, ...extra });
    return true;
  }

  /** 只有标准模式才需要锁屏监听；会话保持模式不随锁屏锁定。 */
  shouldWatchLockScreen(): boolean {
    const sec = this.cfg?.security || {};
    return sec.lock_mode !== "dsh_session" && Boolean(sec.lock_on_lock_screen);
  }

  /** 处理锁屏事件时再读一次当前配置，避免热切换会话保持模式后遗留事件误锁。 */
  lockOnLockScreen(): boolean {
    if (!this.shouldWatchLockScreen()) return false;
    return this.lockNow("session-lock");
  }

  /**
   * Best-effort lock-screen and sleep/resume detection. The desktop probe is
   * injected (main wires the PowerShell watcher; tests inject a stub).
   */
  checkSessionGuards(nowWall: number = Date.now() / 1000, nowMono: number = monoSeconds()): boolean {
    const sec = this.cfg?.security || {};
    if (this.vault.isLocked()) {
      this.guardClock = null;
      return false;
    }
    if (sec.lock_mode === "dsh_session") {
      // No lock-screen / sleep-resume lock either: the only boundaries are a
      // manual lock, a vault switch, or the DSH-owned process exiting.
      this.guardClock = null;
      return false;
    }
    const prev = this.guardClock;
    this.guardClock = [nowWall, nowMono];
    if (sec.lock_on_lock_screen && this.desktopProbe && this.desktopProbe() === true) {
      return this.lockNow("session-lock");
    }
    if (sec.lock_on_resume && prev) {
      const slept = nowWall - prev[0] - (nowMono - prev[1]);
      if (slept > 30) return this.lockNow("resume", { slept_sec: Math.round(slept * 10) / 10 });
    }
    return false;
  }

  /**
   * Re-read config.json. Policy/security/exec/http hot-reload in place; a
   * changed vault path or keepassxc-cli rebuilds the Vault locked and clears
   * derived authority. `--database` runtime override survives policy saves.
   */
  async reloadConfig(loadConfig: (p: string) => any): Promise<Record<string, any>> {
    const configPath = this.cfg._config_path || path.join(this.stateDir, "config.json");
    const previousLockMode = this.cfg?.security?.lock_mode === "dsh_session" ? "dsh_session" : "standard";
    const newCfg = loadConfig(configPath);
    const nextLockMode = newCfg.security?.lock_mode === "dsh_session" ? "dsh_session" : "standard";
    const dbOverride = this.cfg._database_override;
    if (dbOverride) {
      newCfg.database = dbOverride;
      newCfg._database_override = dbOverride;
    }
    newCfg._config_path = path.resolve(configPath);
    newCfg.host = this.host;
    newCfg.port = this.port;
    const norm = (p: string) => {
      const abs = path.resolve(String(p));
      return process.platform === "win32" ? abs.toLowerCase() : abs;
    };
    const oldDb = norm(this.vault.db);
    const newDb = norm(String(newCfg.database));
    const same =
      oldDb === newDb &&
      norm(String(newCfg.keepassxc_cli || "")) === norm(String(this.vault.cli));
    if (!same) {
      let dbStat: fs.Stats | null = null;
      try {
        dbStat = fs.statSync(newCfg.database);
      } catch {
        dbStat = null;
      }
      if (!dbStat || !dbStat.isFile()) throw new ValidationError(`凭证库文件不存在：${newCfg.database}`);
      let cliStat: fs.Stats | null = null;
      try {
        cliStat = fs.statSync(newCfg.keepassxc_cli);
      } catch {
        cliStat = null;
      }
      if (!cliStat || !cliStat.isFile()) throw new ValidationError(`keepassxc-cli 不存在：${newCfg.keepassxc_cli}`);
    }
    if (!same) {
      this.denyAllApprovals();
      this.grants.clear();
      // Cancel in-flight CLI/command/HTTP work on the OLD vault before
      // replacing it, so a response arriving after the switch can never use
      // the previous vault's password or cache.
      try {
        if (!this.vault.lock()) this.vault.cancelOperations();
      } catch {
        /* replacement still drops the reference */
      }
      this.vault = new Vault(newCfg, [...this.vault.unlockArgs], null);
      try {
        if (fs.existsSync(this.masterFile)) fs.unlinkSync(this.masterFile);
      } catch {
        /* ignore */
      }
    } else {
      const v = this.vault;
      v.sshCfg = newCfg.ssh || {};
      v.overrides = newCfg.command_overrides || {};
      v.cli = String(newCfg.keepassxc_cli);
      v.db = String(newCfg.database);
    }
    this.cfg = newCfg;
    // DSH-session mode never keeps a remembered master password: otherwise the
    // next DSH start would auto-unlock and defeat "locked again after restart".
    // Also purge a leftover blob when leaving session mode, so switching back
    // to Standard cannot resurrect a password remembered before session mode.
    if (nextLockMode === "dsh_session" || previousLockMode === "dsh_session") {
      try {
        if (fs.existsSync(this.masterFile)) fs.unlinkSync(this.masterFile);
      } catch {
        /* ignore; auto-unlock is also skipped in this mode */
      }
    }
    this.touch();
    try {
      this.onConfigChanged?.();
    } catch {
      /* hook is best-effort */
    }
    return {
      vaultChanged: !same,
      locked: this.vault.isLocked(),
      database: this.vault.db,
      remembered: fs.existsSync(this.masterFile),
    };
  }

  // ------------------------------------------------------------ approvals
  queueApproval(
    entry: string,
    action: string,
    host: string,
    detail: string,
    timeout: number,
    signal?: AbortSignal,
  ): Promise<string> {
    const aid = crypto.randomBytes(6).toString("hex");
    return new Promise<string>((resolve) => {
      const item: PendingApproval = {
        id: aid,
        entry,
        action,
        host,
        detail: String(detail || "").slice(0, 400),
        created: Date.now() / 1000,
        timeout: Math.max(1, Math.floor(timeout)),
        decision: null,
        finish: () => undefined,
      };
      let settled = false;
      let timer: NodeJS.Timeout | null = null;
      let onAbort: (() => void) | undefined;
      const finish = (choice: string) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        if (onAbort) signal?.removeEventListener("abort", onAbort);
        const finalChoice = item.decision ?? choice;
        this.pending.delete(aid);
        const normalized = ["once", "until_lock", "deny"].includes(finalChoice) ? finalChoice : "deny";
        this.recordApprovalHistory(item, finalChoice === "timeout" ? "timeout" : normalized);
        resolve(normalized);
      };
      item.finish = finish;
      this.pending.set(aid, item);
      timer = setTimeout(() => {
        if (item.decision === null) item.decision = "timeout";
        finish("deny");
      }, item.timeout * 1000);
      timer.unref?.();
      onAbort = () => {
        if (item.decision === null) item.decision = "deny";
        finish("deny");
      };
      if (signal) {
        if (signal.aborted) onAbort();
        else signal.addEventListener("abort", onAbort, { once: true });
      }
    });
  }

  listApprovals(): Record<string, any>[] {
    return [...this.pending.values()].map((it) => ({
      id: it.id,
      entry: it.entry,
      action: it.action,
      host: it.host,
      detail: it.detail,
      created: it.created,
      timeout: it.timeout,
    }));
  }

  private recordApprovalHistory(item: PendingApproval, decision: string): void {
    const rec = {
      id: item.id,
      entry: item.entry,
      action: item.action,
      host: item.host,
      detail: item.detail || "",
      created: item.created,
      timeout: item.timeout,
      decision,
      decided_at: Date.now() / 1000,
    };
    this.approvalHistory.push(rec);
    if (this.approvalHistory.length > 100) this.approvalHistory = this.approvalHistory.slice(-100);
  }

  listApprovalHistory(limit = 30): Record<string, any>[] {
    return [...this.approvalHistory.slice(-Math.max(1, Math.floor(limit)))].reverse();
  }

  listGrants(): { entry: string; host: string; action: string }[] {
    return [...this.grants].map(parseGrantKey).sort((a, b) => {
      return a.entry.localeCompare(b.entry) || a.host.localeCompare(b.host) || a.action.localeCompare(b.action);
    });
  }

  revokeGrants(entry: string, host: string, action?: string | null): number {
    const targetHost = normHost(host);
    const removed: string[] = [];
    for (const g of this.grants) {
      const p = parseGrantKey(g);
      if (p.entry === entry && p.host === targetHost && (!action || p.action === action)) removed.push(g);
    }
    for (const g of removed) this.grants.delete(g);
    if (removed.length) {
      this.audit({ action: "grants-revoke", entry, host: targetHost, op: action || "", count: removed.length });
    }
    return removed.length;
  }

  decideApproval(aid: string, choice: string): boolean {
    if (!["once", "until_lock", "deny"].includes(choice)) return false;
    const it = this.pending.get(aid);
    if (!it || it.decision !== null) return false;
    it.decision = choice;
    it.finish(choice);
    return true;
  }

  denyAllApprovals(): void {
    for (const it of [...this.pending.values()]) {
      if (it.decision === null) {
        it.decision = "deny";
        it.finish("deny");
      }
    }
  }

  // ------------------------------------------------------------ usage & host policy
  usageIndex(maxLines = 5000): { entries: Record<string, { count: number; last_used: string; last_action: string }>; last_unlock: string | null } {
    const entries: Record<string, { count: number; last_used: string; last_action: string }> = {};
    let lastUnlock: string | null = null;
    let lines: string[];
    try {
      lines = fs.readFileSync(this.auditLog.auditFile, "utf8").split(/\r?\n/).filter((l) => l.length > 0);
      lines = lines.slice(-maxLines);
    } catch {
      lines = [];
    }
    for (const ln of lines) {
      let rec: any;
      try {
        rec = JSON.parse(ln);
      } catch {
        continue;
      }
      if (!rec || typeof rec !== "object") continue;
      const ts = rec.ts;
      const action = rec.action;
      if ((action === "unlock" || action === "unlock+remember") && rec.ok && typeof ts === "string") {
        if (lastUnlock === null || ts > lastUnlock) lastUnlock = ts;
      }
      const entry = rec.entry;
      if (
        (action === "http" || action === "exec" || action === "ssh-load") &&
        typeof entry === "string" &&
        entry &&
        !rec.blocked &&
        !rec.error
      ) {
        const cur = (entries[entry] ??= { count: 0, last_used: "", last_action: "" });
        cur.count++;
        if (typeof ts === "string" && ts >= cur.last_used) {
          cur.last_used = ts;
          cur.last_action = action;
        }
      }
    }
    return { entries, last_unlock: lastUnlock };
  }

  async allowedHosts(entry: string): Promise<Set<string>> {
    const pol = this.cfg.policy || {};
    const allow = new Set<string>();
    for (const h of pol.default_allow_hosts || []) {
      const n = normHost(h);
      if (n) allow.add(n);
    }
    const byEntry: Record<string, string[]> = pol.entry_hosts || {};
    const names: string[] = [entry];
    let item: any = null;
    try {
      item = await this.vault.findItem(entry);
    } catch {
      item = null;
    }
    if (item) {
      names.push(item.title || "", item.path || "");
      const uh = urlHost(item.url || "");
      if (uh) allow.add(uh);
    }
    for (const nm of names) {
      for (const h of byEntry[nm] || []) {
        const n = normHost(h);
        if (n) allow.add(n);
      }
    }
    return allow;
  }

  async describeItems(items: Record<string, any>[]): Promise<Record<string, any>[]> {
    const usage = this.usageIndex().entries;
    const out: Record<string, any>[] = [];
    for (const r of items) {
      const row: Record<string, any> = { ...r };
      const p = String(row.path || "");
      row.allowed_hosts = [...(await this.allowedHosts(p))].sort();
      const u = usage[p] || { count: 0, last_used: "" };
      row.last_used = u.last_used || null;
      row.use_count = u.count;
      out.push(row);
    }
    return out;
  }

  async authorizeHost(
    entry: string,
    host: string,
    action: string,
    detail = "",
    signal?: AbortSignal,
  ): Promise<[boolean, string | null]> {
    const pol = this.cfg.policy || {};
    const h = normHost(host);
    if (!h) return [true, null];
    if (signal?.aborted) return [false, "请求已取消"];
    if (this.vault.isLocked()) return [false, "凭证库已锁定"];
    // Bind this authorization decision to one unlock generation. A lock (and
    // any later re-unlock) while the lookup or approval is pending invalidates
    // it; `until_lock` grants must never cross a lock boundary.
    const vaultRef = this.vault;
    const epoch = vaultRef.epoch;
    const key = grantKey(entry, h, action);
    if (h && ((await this.allowedHosts(entry)).has(h) || this.grants.has(key))) {
      if (signal?.aborted) return [false, "请求已取消"];
      if (this.vault !== vaultRef || this.vault.isLocked() || this.vault.epoch !== epoch) {
        return [false, "凭证库在授权期间已锁定或重新解锁，本次请求被拒绝"];
      }
      return [true, null];
    }
    if (pol.approve_unknown_hosts) {
      const timeout = Math.floor(Number(pol.approval_timeout_sec ?? 45) || 45);
      let choice = "deny";
      try {
        if (String(pol.approval_mode ?? "tk").toLowerCase() === "dsh") {
          choice = await this.queueApproval(entry, action, h, detail, timeout, signal);
        } else if (this.approver) {
          choice = await this.approver({ entry, action, host: h, detail, timeout, signal });
        }
      } catch {
        choice = "deny";
      }
      if (signal?.aborted) {
        this.audit({ action: "approve", entry, host: h, op: action, choice: "deny", reason: "request-cancelled" });
        return [false, "请求已取消"];
      }
      if (choice === "once" || choice === "until_lock") {
        if (this.vault !== vaultRef || this.vault.isLocked() || this.vault.epoch !== epoch) {
          this.audit({
            action: "approve", entry, host: h, op: action, choice: "deny",
            reason: "vault-locked-or-reunlocked-during-approval",
          });
          return [false, "凭证库在审批期间已锁定或重新解锁，本次请求被拒绝"];
        }
        if (choice === "until_lock") this.grants.add(key);
        this.audit({ action: "approve", entry, host: h, op: action, choice });
        return [true, null];
      }
      this.audit({ action: "approve", entry, host: h, op: action, choice: "deny" });
      return [false, `用户拒绝了「${entry}」访问 ${h}（${action}）`];
    }
    if (pol.host_enforcement === "enforce") {
      return [
        false,
        `「${entry}」不允许访问主机 ${h}：把它加进 config.json 的 policy.entry_hosts[条目名]，或设好该条目的 URL`,
      ];
    }
    return [true, null];
  }

  // ------------------------------------------------------------ settings
  settingsSnapshot(): Record<string, any> {
    const pol = this.cfg.policy || {};
    const sec = this.cfg.security || {};
    return {
      policy: {
        host_enforcement: pol.host_enforcement ?? "off",
        approve_unknown_hosts: Boolean(pol.approve_unknown_hosts),
        approval_mode: pol.approval_mode ?? "tk",
        approval_timeout_sec: Math.floor(Number(pol.approval_timeout_sec ?? 45) || 45),
        entry_hosts: { ...(pol.entry_hosts || {}) },
        default_allow_hosts: [...(pol.default_allow_hosts || [])],
      },
      security: {
        idle_lock_minutes: Number(sec.idle_lock_minutes ?? 0) || 0,
        lock_mode: sec.lock_mode === "dsh_session" ? "dsh_session" : "standard",
        auto_unlock: Boolean(sec.auto_unlock ?? true),
        require_hello: Boolean(sec.require_hello ?? false),
        unlock_max_attempts: Math.floor(Number(sec.unlock_max_attempts ?? 5) || 5),
        unlock_lockout_sec: Math.floor(Number(sec.unlock_lockout_sec ?? 60) || 60),
        lock_on_lock_screen: Boolean(sec.lock_on_lock_screen ?? false),
        lock_on_resume: Boolean(sec.lock_on_resume ?? false),
      },
      grants: this.listGrants(),
    };
  }

  static validateHostList(raw: unknown): string[] {
    if (!Array.isArray(raw)) throw new ValidationError("主机列表必须是数组");
    if (raw.length > 200) throw new ValidationError("主机列表过长（最多 200 项）");
    const out: string[] = [];
    for (const value of raw) {
      if (typeof value !== "string") throw new ValidationError("主机必须是字符串");
      const s = value.trim().toLowerCase();
      if (!s) continue;
      if (s.includes("://") || s.includes("/") || s.includes("\\") || /\s/.test(s)) {
        throw new ValidationError(`主机格式不合法（只填 hostname，不要带协议/路径）：${value}`);
      }
      const h = normHost(s);
      if (!h || h.length > 253) throw new ValidationError(`主机格式不合法：${value}`);
      if (!out.includes(h)) out.push(h);
    }
    return out;
  }

  async updateSettings(patch: any, loadConfig: (p: string) => any): Promise<Record<string, any>> {
    if (!patch || typeof patch !== "object" || Array.isArray(patch)) throw new ValidationError("请求必须是 JSON 对象");
    const allowed = new Set([
      "host_enforcement", "approve_unknown_hosts", "approval_mode", "approval_timeout_sec",
      "idle_lock_minutes", "entry_hosts", "default_allow_hosts", "lock_on_lock_screen", "lock_on_resume",
      "lock_mode",
    ]);
    const unknown = Object.keys(patch).filter((k) => !allowed.has(k));
    if (unknown.length) throw new ValidationError("不支持的配置项：" + unknown.sort().join(", "));
    const newPol: Record<string, any> = {};
    const newSec: Record<string, any> = {};
    if ("host_enforcement" in patch) {
      if (patch.host_enforcement !== "off" && patch.host_enforcement !== "enforce") {
        throw new ValidationError("host_enforcement 只能是 off 或 enforce");
      }
      newPol.host_enforcement = patch.host_enforcement;
    }
    if ("approve_unknown_hosts" in patch) {
      if (typeof patch.approve_unknown_hosts !== "boolean") throw new ValidationError("approve_unknown_hosts 必须是布尔值");
      newPol.approve_unknown_hosts = patch.approve_unknown_hosts;
    }
    if ("approval_mode" in patch) {
      if (patch.approval_mode !== "tk" && patch.approval_mode !== "dsh") throw new ValidationError("approval_mode 只能是 tk 或 dsh");
      newPol.approval_mode = patch.approval_mode;
    }
    if ("approval_timeout_sec" in patch) {
      const timeout = Number(patch.approval_timeout_sec);
      if (!Number.isInteger(timeout)) throw new ValidationError("approval_timeout_sec 必须是整数");
      if (timeout < 5 || timeout > 600) throw new ValidationError("approval_timeout_sec 需在 5~600 秒之间");
      newPol.approval_timeout_sec = timeout;
    }
    if ("default_allow_hosts" in patch) newPol.default_allow_hosts = Broker.validateHostList(patch.default_allow_hosts);
    if ("entry_hosts" in patch) {
      const rawMap = patch.entry_hosts;
      if (!rawMap || typeof rawMap !== "object" || Array.isArray(rawMap)) throw new ValidationError("entry_hosts 必须是对象");
      const keys = Object.keys(rawMap);
      if (keys.length > 1000) throw new ValidationError("entry_hosts 条目过多");
      const cleaned: Record<string, string[]> = {};
      for (const entry of keys) {
        if (typeof entry !== "string" || !entry.trim()) throw new ValidationError("entry_hosts 的条目名必须是非空字符串");
        if (entry.length > 300) throw new ValidationError("entry_hosts 的条目名过长");
        const hostList = Broker.validateHostList(rawMap[entry]);
        if (hostList.length) cleaned[entry.trim()] = hostList;
      }
      newPol.entry_hosts = cleaned;
    }
    if ("idle_lock_minutes" in patch) {
      const minutes = Number(patch.idle_lock_minutes);
      if (!Number.isFinite(minutes)) throw new ValidationError("idle_lock_minutes 必须是数字");
      if (minutes < 0 || minutes > 1440) throw new ValidationError("idle_lock_minutes 需在 0~1440 分钟之间");
      newSec.idle_lock_minutes = Math.round(minutes * 100) / 100;
    }
    for (const key of ["lock_on_lock_screen", "lock_on_resume"]) {
      if (key in patch) {
        if (typeof patch[key] !== "boolean") throw new ValidationError(`${key} 必须是布尔值`);
        newSec[key] = patch[key];
      }
    }
    if ("lock_mode" in patch) {
      if (patch.lock_mode !== "standard" && patch.lock_mode !== "dsh_session") {
        throw new ValidationError("lock_mode 只能是 standard 或 dsh_session");
      }
      newSec.lock_mode = patch.lock_mode;
    }
    const cfgPath = this.cfg._config_path || path.join(this.stateDir, "config.json");
    const raw = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
    raw.policy = { ...(raw.policy || {}), ...newPol };
    raw.security = { ...(raw.security || {}), ...newSec };
    atomicWriteConfig(cfgPath, raw);
    const res = await this.reloadConfig(loadConfig);
    return { ok: true, ...res, ...this.settingsSnapshot() };
  }

  async setDatabase(rawPath: string, loadConfig: (p: string) => any): Promise<Record<string, any>> {
    const cfgPath = this.cfg._config_path || path.join(this.stateDir, "config.json");
    const label = String(rawPath ?? "").trim();
    if (!label) throw new ValidationError("请填写凭证库文件路径");
    const rawText = fs.readFileSync(cfgPath, "utf8");
    const raw = JSON.parse(rawText);
    let newAbs: string;
    try {
      newAbs = validateVaultPath(label, configRoot(raw, cfgPath));
    } catch (e: any) {
      throw new ValidationError(String(e?.message || e));
    }
    const same =
      (process.platform === "win32" ? newAbs.toLowerCase() : newAbs) ===
      (process.platform === "win32" ? path.resolve(this.vault.db).toLowerCase() : path.resolve(this.vault.db));
    if (same) {
      return { ok: true, vaultChanged: false, locked: this.vault.isLocked(), database: this.vault.db, remembered: fs.existsSync(this.masterFile) };
    }
    raw.database = newAbs;
    atomicWriteConfig(cfgPath, raw);
    // An explicit human UI switch wins over a launch-time --database override.
    const previousOverride = this.cfg._database_override;
    delete this.cfg._database_override;
    try {
      const res = await this.reloadConfig(loadConfig);
      this.audit({ action: "database-set", ok: true, vaultChanged: res.vaultChanged, database: res.database });
      return { ok: true, ...res };
    } catch (e: any) {
      // Transactional: if the candidate cannot be loaded (for example a broken
      // keepassxc_cli path), put the previous config back so disk and the
      // running Vault never disagree.
      try {
        const tmp = `${cfgPath}.restore-${process.pid}-${Date.now()}`;
        fs.writeFileSync(tmp, rawText, "utf8");
        fs.renameSync(tmp, cfgPath);
      } catch {
        /* original .bak remains on disk */
      }
      if (previousOverride) this.cfg._database_override = previousOverride;
      this.audit({ action: "database-set", ok: false, error: String(e?.message || e) });
      throw e;
    }
  }

  // ------------------------------------------------------------ unlock helpers
  async rememberPassword(pw: string): Promise<void> {
    if (this.cfg?.security?.lock_mode === "dsh_session") {
      throw new ValidationError("会话保持解锁模式不保存主密码（DSH 重启后需重新解锁）");
    }
    const blob = await dpapiProtect(pw, dpapiEntropy(this.vault.db));
    fs.mkdirSync(this.stateDir, { recursive: true });
    fs.writeFileSync(this.masterFile, blob);
  }

  async tryAutoUnlock(master: string | null, opts: { forceVerify?: boolean } = {}): Promise<{ master: string | null; note?: string }> {
    const sec = this.cfg.security || {};
    if (sec.lock_mode === "dsh_session") {
      return { master: null, note: "[auto-unlock] 会话保持解锁模式：不自动解锁，DSH 重启后需重新输入主密码" };
    }
    if (master === null && sec.auto_unlock !== false && fs.existsSync(this.masterFile)) {
      try {
        if (sec.require_hello) {
          const avail = await helloAvailable();
          if (!avail) throw new Error("Windows Hello 不可用（未设置 PIN/生物识别或设备不支持）");
          const ok = await helloVerify("解锁 kp-broker 凭证库");
          if (!ok) throw new Error("Windows Hello 验证未通过");
        }
        const plain = await dpapiUnprotect(fs.readFileSync(this.masterFile), dpapiEntropy(this.vault.db));
        return { master: plain, note: "[auto-unlock] 用已记住的主密码（DPAPI）解锁…" };
      } catch (e: any) {
        return { master: null, note: `[auto-unlock] 跳过自动解锁: ${e?.message || e}` };
      }
    }
    return { master };
  }

  async verifyUnlock(pw: string): Promise<void> {
    await this.vault.doUnlock(pw, true);
  }
}
