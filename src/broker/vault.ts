import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { NotFoundError, ValidationError, VaultLockedError } from "./errors";
import { runProcess, type RunResult } from "./proc";
import { progKey } from "./security";
import { decodeBuffer, parseAttachments, parseExportXml, parseLs, secureUnlink, type ExportItem } from "./util";

class AsyncLock {
  private tail: Promise<void> = Promise.resolve();
  async run<T>(fn: () => Promise<T> | T): Promise<T> {
    let release!: () => void;
    const prev = this.tail;
    this.tail = new Promise<void>((r) => {
      release = r;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

const NO_WINDOW = process.platform === "win32" ? 0x08000000 : 0;
void NO_WINDOW;

function whichCommand(prog: string): string | null {
  const dirs = (process.env.PATH || "")
    .split(path.delimiter)
    .map((d) => d.trim().replace(/^"|"$/g, ""))
    .filter(Boolean);
  const exts =
    process.platform === "win32"
      ? (process.env.PATHEXT || ".COM;.EXE;.BAT;.CMD").split(";").filter((e) => /^\.(exe|com)$/i.test(e))
      : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const cand = path.join(dir, prog + ext);
      try {
        if (fs.statSync(cand).isFile()) return cand;
      } catch {
        /* try next */
      }
    }
  }
  return null;
}

export class Vault {
  cli: string;
  db: string;
  unlockArgs: string[];
  pw: string | null;
  sshCfg: any;
  overrides: Record<string, string>;
  allowedCommands: string[];
  private locked: boolean;
  private unlockedAtSec: number;
  private cache: ExportItem[] | null = null;
  private cacheAt = 0;
  private lockEpoch = 0;
  private activeControllers = new Set<AbortController>();
  private readonly mutex = new AsyncLock();

  constructor(cfg: any, unlockArgs: string[], masterPw: string | null) {
    this.cli = String(cfg.keepassxc_cli || "keepassxc-cli");
    this.db = String(cfg.database || "");
    this.unlockArgs = [...unlockArgs];
    this.pw = masterPw;
    this.sshCfg = cfg.ssh || {};
    this.overrides = cfg.command_overrides || {};
    this.allowedCommands = Array.isArray(cfg.exec?.allowed_commands) ? cfg.exec.allowed_commands : [];
    this.locked = masterPw === null && !this.unlockArgs.includes("--no-password");
    this.unlockedAtSec = this.locked ? 0 : Date.now() / 1000;
  }

  isLocked(): boolean {
    return this.locked;
  }

  get unlockedAt(): number {
    return this.unlockedAtSec;
  }

  /** Monotonic generation: increments on every lock, never reused across unlocks. */
  get epoch(): number {
    return this.lockEpoch;
  }

  /** Track an auxiliary operation (e.g. broker-side HTTP) that must abort on lock. */
  beginOperation(): AbortController {
    const controller = new AbortController();
    this.activeControllers.add(controller);
    return controller;
  }

  endOperation(controller: AbortController): void {
    this.activeControllers.delete(controller);
  }

  /** Clear the in-memory master password and cache. Key-file vaults cannot be locked. */
  lock(): boolean {
    if (this.unlockArgs.includes("--no-password")) return false;
    this.revokeOperations();
    this.pw = null;
    this.locked = true;
    this.unlockedAtSec = 0;
    return true;
  }

  /** Invalidate authority and abort in-flight work; used on vault switch even for key-file vaults. */
  cancelOperations(): void {
    this.revokeOperations();
  }

  private revokeOperations(): void {
    this.lockEpoch++;
    // Cancel every in-flight CLI/child operation; nothing may keep using the
    // password or start new work after lock() returns.
    for (const controller of [...this.activeControllers]) {
      try {
        controller.abort();
      } catch {
        /* ignore */
      }
    }
    this.activeControllers.clear();
    this.cache = null;
    this.cacheAt = 0;
  }

  async doUnlock(master: string, forceVerify = false): Promise<void> {
    return await this.mutex.run(async () => {
      if (!master) throw new ValidationError("主密码为空");
      if (!this.locked && !forceVerify) {
        if (!this.unlockedAtSec) this.unlockedAtSec = Date.now() / 1000;
        return;
      }
      const old = { pw: this.pw, locked: this.locked, unlockedAt: this.unlockedAtSec };
      const epoch = this.lockEpoch;
      this.pw = master;
      this.locked = false;
      this.cache = null;
      this.cacheAt = 0;
      try {
        await this.listingLocked(false, 0);
      } catch (e) {
        if (this.lockEpoch === epoch) {
          this.pw = old.pw;
          this.locked = old.locked;
          this.unlockedAtSec = old.unlockedAt;
        } else {
          // A concurrent lock() wins; never resurrect the old unlocked state.
          this.pw = null;
          this.locked = true;
          this.unlockedAtSec = 0;
        }
        this.cache = null;
        this.cacheAt = 0;
        throw e;
      }
      if (this.lockEpoch !== epoch || this.locked) {
        this.pw = null;
        this.locked = true;
        this.unlockedAtSec = 0;
        this.cache = null;
        this.cacheAt = 0;
        throw new VaultLockedError("凭证库已锁定");
      }
      this.unlockedAtSec = Date.now() / 1000;
    });
  }

  private cliStdin(extra?: string[]): Buffer | undefined {
    const parts: string[] = [];
    if (this.pw) parts.push(this.pw);
    if (extra) parts.push(...extra);
    if (!parts.length) return undefined;
    return Buffer.from(parts.join("\n") + "\n", "utf8");
  }

  private async runCli(
    args: string[],
    timeoutSec = 60,
    extraStdin?: string[],
    signal?: AbortSignal,
  ): Promise<{ rc: number; out: string; err: string }> {
    if (this.locked) throw new VaultLockedError("凭证库已锁定");
    const epoch = this.lockEpoch;
    const controller = new AbortController();
    this.activeControllers.add(controller);
    const forwardAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener("abort", forwardAbort, { once: true });
    }
    try {
      const r = await runProcess(this.cli, args, {
        input: this.cliStdin(extraStdin),
        timeoutMs: Math.max(1, timeoutSec) * 1000,
        maxBuffer: 64 * 1024 * 1024,
        signal: controller.signal,
      });
      if (r.aborted || this.locked || this.lockEpoch !== epoch) {
        if (signal?.aborted) throw new Error("请求已取消");
        throw new VaultLockedError("凭证库已锁定");
      }
      if (r.notFound) {
        return { rc: 127, out: "", err: `keepassxc-cli 不存在或无法执行：${this.cli}` };
      }
      if (r.timedOut) return { rc: 124, out: decodeBuffer(r.stdout), err: `keepassxc-cli 执行超时（${timeoutSec}s）` };
      return { rc: r.rc, out: decodeBuffer(r.stdout), err: decodeBuffer(r.stderr) };
    } finally {
      signal?.removeEventListener("abort", forwardAbort);
      this.activeControllers.delete(controller);
    }
  }

  /**
   * Run a non-vault child process (ssh-add, ssh-agent queries, icacls) under
   * the same lock epoch and abort tracking as keepassxc-cli.
   */
  private async runTracked(
    exe: string,
    args: string[],
    opts: { timeoutMs?: number; input?: Buffer | string; signal?: AbortSignal } = {},
  ): Promise<RunResult> {
    if (this.locked) throw new VaultLockedError("凭证库已锁定");
    const epoch = this.lockEpoch;
    const controller = new AbortController();
    this.activeControllers.add(controller);
    const forwardAbort = () => controller.abort();
    if (opts.signal) {
      if (opts.signal.aborted) controller.abort();
      else opts.signal.addEventListener("abort", forwardAbort, { once: true });
    }
    try {
      const r = await runProcess(exe, args, {
        timeoutMs: opts.timeoutMs,
        input: opts.input,
        signal: controller.signal,
      });
      if (opts.signal?.aborted) throw new Error("请求已取消");
      if (r.aborted || this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("凭证库已锁定");
      return r;
    } finally {
      opts.signal?.removeEventListener("abort", forwardAbort);
      this.activeControllers.delete(controller);
    }
  }

  async paths(): Promise<string[]> {
    return await this.mutex.run(async () => {
      const { rc, out, err } = await this.runCli(["ls", "-R", ...this.unlockArgs, this.db]);
      if (rc !== 0) throw new Error(err.trim() || `ls 失败 rc=${rc}`);
      return parseLs(out);
    });
  }

  async fields(itemPath: string, wantNotes = false): Promise<Record<string, any> | null> {
    return await this.mutex.run(async () => {
      const attrs = ["-a", "Title", "-a", "UserName", "-a", "URL"];
      if (wantNotes) attrs.push("-a", "Notes");
      const { rc, out } = await this.runCli(["show", "-q", ...attrs, ...this.unlockArgs, this.db, itemPath]);
      if (rc !== 0) return null;
      const lines = out.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
      const rec: Record<string, any> = {
        path: itemPath,
        title: lines[0] ?? "",
        username: lines[1] ?? "",
        url: lines[2] ?? "",
      };
      if (wantNotes) rec.notes = lines.slice(3).join("\n").replace(/\n+$/, "");
      return rec;
    });
  }

  private async listingLocked(wantNotes: boolean, ttl: number): Promise<ExportItem[]> {
    if (this.locked) throw new VaultLockedError("凭证库已锁定");
    const epoch = this.lockEpoch;
    const now = Date.now() / 1000;
    if (this.cache !== null && now - this.cacheAt < ttl) {
      const cachedHasNotes = this.cache.some((r) => "notes" in r);
      if (wantNotes) {
        if (cachedHasNotes) return this.cache;
      } else {
        if (!cachedHasNotes) return this.cache;
        return this.cache.map(({ notes: _n, ...rest }) => rest as ExportItem);
      }
    }
    const { rc, out, err } = await this.runCli(["export", "-q", "-f", "xml", ...this.unlockArgs, this.db], 60);
    if (rc !== 0) throw new Error(err.trim() || `export 失败 rc=${rc}`);
    // lock() may have happened while keepassxc-cli was decrypting; discard the
    // result and never repopulate the cache after a lock.
    if (this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("凭证库已锁定");
    const items = parseExportXml(out);
    if (wantNotes) {
      this.cache = items.map((it) => ({ ...it }));
      this.cacheAt = now;
      return this.cache;
    }
    // Note-bearing cache is only built on explicit wantNotes=true; cached
    // metadata never keeps notes around when the caller did not ask for them.
    const stripped = items.map(({ notes: _n, ...rest }) => rest as ExportItem);
    this.cache = stripped;
    this.cacheAt = now;
    return stripped;
  }

  /**
   * Whole-vault metadata via one `export -f xml` (one Argon2 unlock, not N).
   * Passwords are dropped by the parser; notes are only included when asked.
   */
  async listing(wantNotes = false, ttl = 300): Promise<ExportItem[]> {
    return await this.mutex.run(() => this.listingLocked(wantNotes, ttl));
  }

  /** Plaintext secret — only ever called by runWithSecret / broker HTTP auth. */
  async secret(itemPath: string, signal?: AbortSignal): Promise<string> {
    return await this.mutex.run(async () => {
      if (this.locked) throw new VaultLockedError("凭证库已锁定");
      const epoch = this.lockEpoch;
      const { rc, out, err } = await this.runCli(
        ["show", "-q", "-s", "-a", "Password", ...this.unlockArgs, this.db, itemPath],
        60,
        undefined,
        signal,
      );
      if (signal?.aborted) throw new Error("请求已取消");
      if (this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("凭证库已锁定");
      if (rc !== 0) throw new NotFoundError(err.trim() || `取值失败 rc=${rc}`);
      return out.replace(/[\r\n]+$/, "");
    });
  }

  resolveExecutable(rawName: string): string {
    const prog = progKey(rawName);
    const override = this.overrides[prog];
    if (typeof override === "string" && override.trim()) return override.trim();
    for (const item of this.allowedCommands) {
      if (typeof item === "string" && (item.includes("/") || item.includes("\\"))) {
        if (progKey(item) === prog) return item;
      }
    }
    return whichCommand(prog) || prog;
  }

  async findItem(entry: string, ttl = 300): Promise<ExportItem | null> {
    const items = await this.listing(false, ttl);
    return items.find((r) => r.path === entry) ?? items.find((r) => r.title === entry) ?? null;
  }

  async totp(entry: string): Promise<{ code: string; period: number; remaining: number }> {
    if (!entry || entry.startsWith("-")) throw new ValidationError("entry 非法");
    return await this.mutex.run(async () => {
      const { rc, out, err } = await this.runCli(["show", "-q", "-t", ...this.unlockArgs, this.db, entry]);
      if (rc !== 0) {
        let msg = err.trim() || `读取 TOTP 失败 rc=${rc}`;
        if (!/totp/i.test(msg)) msg += "（TOTP）";
        throw new NotFoundError(msg);
      }
      let code = "";
      for (const line of out.replace(/\r/g, "\n").split("\n")) {
        const s = line.trim();
        if (/^\d{6,8}$/.test(s)) {
          code = s;
          break;
        }
      }
      if (!code) throw new Error("无法解析该条目的 TOTP（KeePassXC 没有返回数字验证码）");
      const period = 30;
      const remaining = period - Math.floor(Date.now() / 1000) % period;
      return { code, period, remaining };
    });
  }

  async runWithSecret(
    entry: string,
    argv: string[],
    useStdin = false,
    timeoutSec = 60,
    signal?: AbortSignal,
  ): Promise<{ rc: number; stdout: string; stderr: string; sensitive: string[] }> {
    const epoch = this.lockEpoch;
    const secret = await this.secret(entry, signal);
    if (signal?.aborted) throw new Error("请求已取消");
    if (this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("凭证库已锁定");
    if (!argv.length) throw new ValidationError("argv 不能为空");
    const exe = this.resolveExecutable(argv[0]);
    const realArgv = [exe, ...argv.slice(1).map((a) => a.replaceAll("{secret}", secret))];
    const sensitive = [secret];
    for (const a of realArgv) {
      if (a !== secret && a.includes(secret)) sensitive.push(Buffer.from(a, "utf8").toString("base64"));
    }
    const controller = new AbortController();
    this.activeControllers.add(controller);
    const forwardAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener("abort", forwardAbort, { once: true });
    }
    try {
      // A lock could have landed between secret() resolving and this spawn.
      if (signal?.aborted) throw new Error("请求已取消");
      if (this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("凭证库已锁定");
      const r = await runProcess(realArgv[0], realArgv.slice(1), {
        input: useStdin ? Buffer.from(secret + "\n", "utf8") : undefined,
        timeoutMs: Math.max(1, timeoutSec) * 1000,
        signal: controller.signal,
      });
      if (r.aborted || this.locked || this.lockEpoch !== epoch) {
        if (signal?.aborted) throw new Error("请求已取消");
        throw new VaultLockedError("凭证库已锁定，命令已取消");
      }
      if (r.notFound) return { rc: 127, stdout: "", stderr: `命令不存在: ${argv[0]}`, sensitive };
      if (r.timedOut) return { rc: 124, stdout: decodeBuffer(r.stdout), stderr: `执行超时（${timeoutSec}s）`, sensitive };
      if (r.rc === 126 && r.error) return { rc: 126, stdout: "", stderr: `无法执行: ${r.error}`, sensitive };
      return { rc: r.rc, stdout: decodeBuffer(r.stdout), stderr: decodeBuffer(r.stderr), sensitive };
    } finally {
      signal?.removeEventListener("abort", forwardAbort);
      this.activeControllers.delete(controller);
    }
  }

  entryCount(): number | null {
    return this.cache !== null ? this.cache.length : null;
  }

  invalidate(): void {
    this.cache = null;
    this.cacheAt = 0;
  }

  // ------------------------------------------------------------ write API
  async mkdir(groupRaw: string): Promise<{ group: string; created: boolean; already_existed: boolean }> {
    const group = String(groupRaw || "").trim().replace(/^\/+|\/+$/g, "");
    if (!group) throw new ValidationError("group 不能为空");
    return await this.mutex.run(async () => {
      const { rc, err } = await this.runCli(["mkdir", "-q", ...this.unlockArgs, this.db, group]);
      const low = err.toLowerCase();
      const exists = err.includes("存在") || low.includes("already exists");
      if (rc !== 0 && !exists) throw new Error(err.trim() || `mkdir 失败 rc=${rc}`);
      this.invalidate();
      return { group, created: rc === 0, already_existed: exists };
    });
  }

  async addEntry(input: {
    group?: string;
    title?: string;
    username?: string;
    password?: string | null;
    url?: string;
    notes?: string;
  }): Promise<{ path: string }> {
    const title = String(input.title || "").trim();
    if (!title) throw new ValidationError("title 不能为空");
    const group = String(input.group || "").replace(/^\/+|\/+$/g, "");
    const itemPath = group ? `${group}/${title}` : title;
    if (itemPath.startsWith("-")) throw new ValidationError("path 非法");
    return await this.mutex.run(async () => {
      const args = ["add", "-q"];
      const password = input.password ?? null;
      if (password !== null) args.push("-p");
      if (input.username) args.push("-u", String(input.username));
      if (input.url) args.push("--url", String(input.url));
      if (input.notes) args.push("--notes", String(input.notes));
      args.push(...this.unlockArgs, this.db, itemPath);
      const { rc, err } = await this.runCli(args, 60, password !== null ? [password, password] : undefined);
      if (rc !== 0) throw new Error(err.trim() || `add 失败 rc=${rc}`);
      this.invalidate();
      return { path: itemPath };
    });
  }

  async editEntry(
    entry: string,
    fields: { title?: string; username?: string; password?: string; url?: string; notes?: string },
  ): Promise<{ entry: string; title?: string | null }> {
    if (!entry || entry.startsWith("-")) throw new ValidationError("entry 非法");
    return await this.mutex.run(async () => {
      const args = ["edit", "-q"];
      if (fields.title !== undefined) args.push("--title", fields.title);
      if (fields.username !== undefined) args.push("-u", fields.username);
      if (fields.url !== undefined) args.push("--url", fields.url);
      if (fields.notes !== undefined) args.push("--notes", fields.notes);
      if (fields.password !== undefined) args.push("-p");
      args.push(...this.unlockArgs, this.db, entry);
      const { rc, err } = await this.runCli(
        args,
        60,
        fields.password !== undefined ? [fields.password, fields.password] : undefined,
      );
      if (rc !== 0) throw new Error(err.trim() || `edit 失败 rc=${rc}`);
      this.invalidate();
      return { entry, title: fields.title ?? null };
    });
  }

  async attach(entry: string, src: string, name?: string | null): Promise<{ entry: string; attachment: string; bytes: number }> {
    if (!entry || entry.startsWith("-")) throw new ValidationError("entry 非法");
    let st: fs.Stats;
    try {
      st = fs.statSync(src);
    } catch {
      throw new NotFoundError(`文件不存在: ${src}`);
    }
    if (!st.isFile()) throw new NotFoundError(`文件不存在: ${src}`);
    const att = String(name || path.basename(src)).trim();
    return await this.mutex.run(async () => {
      const { rc, err } = await this.runCli(["attachment-import", "-q", "-f", ...this.unlockArgs, this.db, entry, att, src]);
      if (rc !== 0) throw new Error(err.trim() || `导入附件失败 rc=${rc}`);
      this.invalidate();
      return { entry, attachment: att, bytes: st.size };
    });
  }

  async attachments(entry: string): Promise<{ name: string; bytes: number }[]> {
    return await this.mutex.run(async () => {
      const { rc, out, err } = await this.runCli(["show", "-q", "--show-attachments", ...this.unlockArgs, this.db, entry]);
      if (rc !== 0) throw new NotFoundError(err.trim() || `读取条目失败 rc=${rc}`);
      return parseAttachments(out);
    });
  }

  sshAddExe(): string {
    return this.sshCfg.ssh_add || "ssh-add";
  }

  async sshList(signal?: AbortSignal): Promise<{ count: number; keys: string[]; note: string }> {
    const r = await this.runTracked(this.sshAddExe(), ["-l"], { timeoutMs: 30_000, signal });
    const out = decodeBuffer(r.stdout);
    const err = decodeBuffer(r.stderr);
    const keys: string[] = [];
    for (const line of out.replace(/\r\n/g, "\n").split("\n")) {
      if (/^\s*\d+\s+(SHA256|MD5):\S+/.test(line)) keys.push(line.trim());
    }
    return { count: keys.length, keys, note: keys.length ? "" : err.trim() || "agent 里没有钥匙" };
  }

  async sshClear(signal?: AbortSignal): Promise<{ rc: number; stdout: string; stderr: string }> {
    const r = await this.runTracked(this.sshAddExe(), ["-D"], { timeoutMs: 30_000, signal });
    return { rc: r.rc, stdout: decodeBuffer(r.stdout).trim(), stderr: decodeBuffer(r.stderr).trim() };
  }

  async sshLoad(entry: string, attachment?: string | null, signal?: AbortSignal): Promise<Record<string, any>> {
    const startEpoch = this.lockEpoch;
    const ensureLive = () => {
      if (this.locked || this.lockEpoch !== startEpoch) {
        throw new VaultLockedError("凭证库已锁定或已换库，SSH 载入已取消");
      }
    };
    const items = await this.attachments(entry);
    ensureLive();
    if (!items.length) throw new NotFoundError("该条目没有附件（私钥要作为附件存进 kdbx）");
    const names = items.map((a) => a.name);
    let name: string;
    if (attachment) {
      if (!names.includes(attachment)) throw new NotFoundError(`没有名为 ${JSON.stringify(attachment)} 的附件；可选: ${JSON.stringify(names)}`);
      name = attachment;
    } else if (items.length === 1) {
      name = names[0];
    } else {
      throw new NotFoundError(`条目有 ${items.length} 个附件，请用 attachment 指定: ${JSON.stringify(names)}`);
    }
    const before = new Set((await this.sshList(signal)).keys);
    ensureLive();
    const tmp = path.join(os.tmpdir(), `kp-${crypto.randomBytes(8).toString("hex")}.key`);
    try {
      const { rc, err } = await this.runCli(
        ["attachment-export", "-q", ...this.unlockArgs, this.db, entry, name, tmp],
        60,
        undefined,
        signal,
      );
      ensureLive();
      if (rc !== 0) throw new Error(err.trim() || `导出附件失败 rc=${rc}`);
      const user = process.env.USERNAME || "";
      if (process.platform === "win32" && user) {
        try {
          await this.runTracked("icacls", [tmp, "/inheritance:r", "/grant:r", `${user}:F`], { timeoutMs: 15_000, signal });
        } catch (e) {
          if (e instanceof VaultLockedError) throw e;
          /* best effort */
        }
      }
      ensureLive();
      const cmd = [this.sshAddExe()];
      const life = Math.floor(Number(this.sshCfg.lifetime_sec) || 0);
      if (life > 0) cmd.push("-t", String(life));
      cmd.push(tmp);
      const r = await this.runTracked(cmd[0], cmd.slice(1), { timeoutMs: 30_000, signal });
      ensureLive();
      const addOut = decodeBuffer(r.stdout);
      const addErr = decodeBuffer(r.stderr);
      if (r.rc !== 0) throw new Error((addErr || addOut).trim() || `ssh-add 失败 rc=${r.rc}`);
    } finally {
      secureUnlink(tmp);
    }
    const after = (await this.sshList(signal)).keys;
    ensureLive();
    return {
      ok: true,
      entry,
      attachment: name,
      added: after.filter((k) => !before.has(k)),
      total: after.length,
      tmp_removed: !fs.existsSync(tmp),
    };
  }
}
