import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { verifyAudit } from "./audit";
import type { Broker } from "./broker";
import { loadConfig } from "./config";
import { NotFoundError, ValidationError, VaultLockedError } from "./errors";
import { extractDestinationsStrict, normHost, progKey, urlHost, validateArgv } from "./security";
import { redactAll, localStamp } from "./util";

const VERSION = "3.2.0";

export function brokerVersion(): string {
  return VERSION;
}

function timingSafeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash("sha256").update(a).digest();
  const hb = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function send(res: http.ServerResponse, code: number, obj: unknown): void {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  try {
    res.writeHead(code, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": String(body.length),
    });
    res.end(body);
  } catch {
    /* client disconnected (poll timeout) — not an error */
  }
}

function errorText(e: any): string {
  return String(e?.message || e);
}

/** Authorization failures caused by a lock or vault-generation change are 423, not policy denials. */
function lockedDenial(why: string | null | undefined): boolean {
  return /^凭证库(?:已锁定|在(?:授权|审批)期间已锁定或重新解锁)/.test(String(why || ""));
}

async function readBody(req: http.IncomingMessage): Promise<any> {
  const rawLen = req.headers["content-length"];
  const n = Number(rawLen || 0);
  if (!n || n <= 0 || n > 1_000_000) {
    req.resume();
    return {};
  }
  return await new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size <= 1_000_000) chunks.push(c);
    });
    req.on("end", () => {
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        resolve(parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {});
      } catch {
        resolve({});
      }
    });
    req.on("error", () => resolve({}));
  });
}

function forceFlag(v: unknown): boolean {
  return ["1", "true", "yes"].includes(String(v ?? "").toLowerCase());
}

function intParam(v: unknown, fallback: number): number {
  const n = Number(v);
  return Number.isFinite(n) ? Math.floor(n) : fallback;
}

function renderIndex(items: any[], db: string): string {
  const lines = [
    "---",
    "title: 凭证索引（自动生成，不含密码）",
    "tags: [凭证, 索引, 保险箱]",
    `updated: ${localStamp().slice(0, 10)}`,
    "source: kp-broker /index",
    "status: stable",
    "---",
    "",
    "# 凭证索引",
    "",
    "> **本文件由 kp-broker 自动生成，只含条目名 / 用户名 / URL，不含任何密码。**",
    "> 用途：让 AI 知道「有哪些账号」，用于回答「我有哪些账号」「这个系统该用哪个账号」类问题。",
    "> 密码一律通过 `kp exec` 由 broker 注入，AI 不可见。",
    `> 库文件：\`${db}\``,
    "",
    "| # | 条目 | 用户名 | URL |",
    "|---|------|--------|-----|",
  ];
  const cell = (s: string) => String(s || "").replace(/\|/g, "\\|").replace(/\n/g, " ").trim();
  items.forEach((r, i) => lines.push(`| ${i + 1} | ${cell(r.path)} | ${cell(r.username)} | ${cell(r.url)} |`));
  lines.push("", `共 ${items.length} 条。`, "");
  return lines.join("\n");
}

interface HttpResult {
  status: number;
  headers: [string, string][];
  raw: Buffer;
  truncated: boolean;
}

function requestOnce(
  target: URL,
  method: string,
  headers: Record<string, string>,
  body: Buffer | null,
  timeoutMs: number,
  limit: number,
  signal?: AbortSignal,
): Promise<HttpResult> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("请求已取消"));
      return;
    }
    let settled = false;
    const lib = target.protocol === "https:" ? https : http;
    const reqHeaders: Record<string, string> = { ...headers };
    if (body) reqHeaders["Content-Length"] = String(body.length);
    const cleanup = () => signal?.removeEventListener("abort", onAbort);
    const fail = (e: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(e);
    };
    const succeed = (r: HttpResult) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(r);
    };
    function onAbort(): void {
      const err = new Error("请求已取消");
      try {
        req.destroy(err);
      } catch {
        /* ignore */
      }
      fail(err);
    }
    const req = lib.request(
      {
        protocol: target.protocol,
        hostname: target.hostname.replace(/^\[|\]$/g, ""),
        port: target.port || undefined,
        path: target.pathname + target.search,
        method,
        headers: reqHeaders,
        timeout: timeoutMs,
      },
      (res) => {
        const status = res.statusCode || 0;
        const rawHeaders = res.rawHeaders || [];
        const outHeaders: [string, string][] = [];
        for (let i = 0; i + 1 < rawHeaders.length; i += 2) outHeaders.push([rawHeaders[i], rawHeaders[i + 1]]);
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;
        let finished = false;
        const finish = () => {
          if (finished) return;
          finished = true;
          succeed({ status, headers: outHeaders, raw: Buffer.concat(chunks), truncated });
        };
        res.on("data", (d: Buffer) => {
          if (total + d.length > limit) {
            const keep = Math.max(0, limit - total);
            if (keep > 0) chunks.push(d.subarray(0, keep));
            total = limit + 1;
            truncated = true;
            res.destroy();
            finish();
            return;
          }
          total += d.length;
          chunks.push(d);
        });
        res.on("end", finish);
        res.on("aborted", () => {
          if (truncated) finish();
          else fail(new Error("HTTP 响应被中止（连接提前关闭）"));
        });
        res.on("close", () => {
          if (!finished && !res.complete) {
            if (truncated) finish();
            else fail(new Error("HTTP 响应不完整（连接提前关闭）"));
          }
        });
        res.on("error", (e) => {
          if (truncated) finish();
          else fail(e);
        });
      },
    );
    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) onAbort();
    req.on("timeout", () => req.destroy(new Error("请求超时")));
    req.on("error", (e) => fail(e));
    if (body) req.write(body);
    req.end();
  });
}

class HttpFetchError extends Error {}

async function performHttp(opts: {
  url: URL;
  method: string;
  headers: Record<string, string>;
  body: Buffer | null;
  timeoutMs: number;
  limit: number;
  follow: boolean;
  signal?: AbortSignal;
}): Promise<HttpResult> {
  let current = opts.url;
  let method = opts.method;
  let body = opts.body;
  let headers = { ...opts.headers };
  for (let redirects = 0; ; redirects++) {
    if (opts.signal?.aborted) throw new Error("请求已取消");
    const r = await requestOnce(current, method, headers, body, opts.timeoutMs, opts.limit, opts.signal);
    if (!opts.follow || ![301, 302, 303, 307, 308].includes(r.status)) return r;
    const location = r.headers.find(([k]) => k.toLowerCase() === "location")?.[1];
    if (!location) return r;
    if (redirects >= 10) throw new HttpFetchError("重定向次数过多");
    let next: URL;
    try {
      next = new URL(location, current);
    } catch {
      throw new HttpFetchError("重定向目标无法解析");
    }
    if (next.protocol !== "http:" && next.protocol !== "https:") {
      throw new HttpFetchError("重定向到非 http/https 目标被拒绝");
    }
    const newHost = normHost(next.hostname);
    if (!newHost || newHost !== normHost(current.hostname)) {
      throw new HttpFetchError(`跨主机重定向被拒绝（${newHost || "未知主机"}）`);
    }
    if (current.protocol === "https:" && next.protocol === "http:") {
      throw new HttpFetchError("HTTPS 到 HTTP 的降级重定向被拒绝");
    }
    if (r.status === 303 || ((r.status === 301 || r.status === 302) && method !== "GET" && method !== "HEAD")) {
      method = "GET";
      body = null;
      delete headers["Content-Length"];
      delete headers["Content-Type"];
      delete headers["content-length"];
      delete headers["content-type"];
    }
    current = next;
  }
}

export function createBrokerServer(broker: Broker, shutdown?: () => void): http.Server {
  return http.createServer((req, res) => {
    void handle(broker, req, res, shutdown).catch((e) => {
      try {
        send(res, 500, { error: errorText(e) });
      } catch {
        /* ignore */
      }
    });
  });
}

async function handle(broker: Broker, req: http.IncomingMessage, res: http.ServerResponse, shutdown?: () => void): Promise<void> {
  const b = broker;
  // A cancelled caller closes its socket; abort any broker-side credential /
  // child-process / outbound-HTTP work owned by this request.
  const requestAbort = new AbortController();
  const signal = requestAbort.signal;
  res.on("close", () => {
    if (!res.writableEnded) requestAbort.abort();
  });
  // ---- auth guard: no browser Origin, Host loopback, Bearer token
  if (req.headers.origin) {
    send(res, 403, { error: "拒绝来自浏览器的请求" });
    return;
  }
  const hostHeader = String(req.headers.host || "").toLowerCase();
  if (hostHeader && !hostHeader.startsWith("127.0.0.1") && !hostHeader.startsWith("localhost")) {
    send(res, 403, { error: "Host 不被允许" });
    return;
  }
  const auth = String(req.headers.authorization || "");
  if (!auth.startsWith("Bearer ") || !timingSafeEqual(auth.slice(7), b.token)) {
    send(res, 401, { error: "鉴权失败" });
    return;
  }
  let u: URL;
  try {
    u = new URL(req.url || "/", "http://127.0.0.1");
  } catch {
    send(res, 400, { error: "URL 非法" });
    return;
  }
  const pathname = u.pathname;
  if (!["/health", "/approvals", "/policy"].includes(pathname)) b.touch();
  const needUnlocked = (): boolean => {
    if (b.vault.isLocked()) {
      send(res, 423, { error: "凭证库已锁定：请在 DSH 侧栏「凭证桥」面板解锁（或运行 kp unlock）" });
      return false;
    }
    return true;
  };
  const writeGuard = (): boolean => {
    if (b.cfg?.write?.enabled === false) {
      send(res, 403, { error: "写入已禁用（config.json 的 write.enabled=false）" });
      return false;
    }
    return true;
  };

  try {
    if (req.method === "GET") {
      // Metadata endpoints stay readable while locked; every credential endpoint needs an unlocked vault.
      if (!["/health", "/audit", "/approvals", "/policy"].includes(pathname) && !needUnlocked()) return;
      if (pathname === "/health") {
        const locked = b.vault.isLocked();
        const force = forceFlag(u.searchParams.get("count"));
        let n: number | null = null;
        if (!locked) {
          try {
            n = b.vault.entryCount();
            if (n === null || force) n = (await b.vault.listing(false, 0)).length;
          } catch (e) {
            send(res, 500, { ok: false, error: errorText(e) });
            return;
          }
        }
        const sessionLockMode = b.cfg?.security?.lock_mode === "dsh_session";
        let rememberedAt: number | null = null;
        if (!sessionLockMode) {
          try {
            rememberedAt = fs.statSync(b.masterFile).mtimeMs / 1000;
          } catch {
            rememberedAt = null;
          }
        }
        send(res, 200, {
          ok: true,
          version: VERSION,
          locked,
          entries: n,
          database: b.vault.db,
          database_exists: fs.existsSync(b.vault.db),
          unlock: locked ? "locked" : b.vault.pw === null ? "key-file" : "master-password(memory)",
          remembered: !sessionLockMode && fs.existsSync(b.masterFile),
          remembered_at: rememberedAt,
          unlocked_at: b.vault.unlockedAt || null,
          uptime_sec: Math.floor(Date.now() / 1000 - b.started),
          port: b.port,
          idle_lock_minutes: Number(b.cfg?.security?.idle_lock_minutes || 0),
          lock_mode: sessionLockMode ? "dsh_session" : "standard",
          managed: b.owner.managed === true,
          owner_pid: b.owner.managed && b.owner.pid ? b.owner.pid : null,
          last_activity_sec: Math.round((b.lastActivity !== undefined ? nowMono(b) - b.lastActivity : 0) * 10) / 10,
        });
        return;
      }
      if (pathname === "/policy") {
        send(res, 200, { ok: true, ...b.settingsSnapshot() });
        return;
      }
      if (pathname === "/totp") {
        const entry = String(u.searchParams.get("entry") || "").trim();
        if (!entry) {
          send(res, 400, { error: "缺少 entry" });
          return;
        }
        try {
          const result = await b.vault.totp(entry);
          b.audit({ action: "totp", entry });
          send(res, 200, { entry, ...result });
        } catch (e) {
          if (e instanceof ValidationError) send(res, 400, { error: errorText(e) });
          else if (e instanceof NotFoundError) send(res, 404, { error: errorText(e) });
          else if (e instanceof VaultLockedError) send(res, 423, { error: errorText(e) });
          else send(res, 500, { error: errorText(e) });
        }
        return;
      }
      if (pathname === "/audit") {
        const tail = Math.max(1, Math.min(intParam(u.searchParams.get("tail") || "20", 20) || 20, 1000));
        const actionFilter = String(u.searchParams.get("action") || "").trim().toLowerCase();
        const entryFilter = String(u.searchParams.get("entry") || "").trim().toLowerCase();
        const items: any[] = [];
        try {
          const lines = fs.readFileSync(b.auditLog.auditFile, "utf8").split(/\r?\n/);
          const matching: any[] = [];
          for (const ln of lines) {
            if (!ln) continue;
            let rec: any;
            try {
              rec = JSON.parse(ln);
            } catch {
              continue;
            }
            if (actionFilter && String(rec.action || "").toLowerCase() !== actionFilter) continue;
            if (entryFilter && !String(rec.entry || "").toLowerCase().includes(entryFilter)) continue;
            matching.push(rec);
          }
          items.push(...matching.slice(-tail));
        } catch {
          /* missing audit log -> empty */
        }
        send(res, 200, { count: items.length, items });
        return;
      }
      if (pathname === "/approvals") {
        const items = b.listApprovals();
        send(res, 200, {
          count: items.length,
          items,
          history: b.listApprovalHistory(),
          grants: b.listGrants(),
        });
        return;
      }
      if (pathname === "/attachments") {
        const entry = String(u.searchParams.get("entry") || "").trim();
        if (!entry) {
          send(res, 400, { error: "缺少 entry" });
          return;
        }
        try {
          const items = await b.vault.attachments(entry);
          send(res, 200, { entry, count: items.length, items });
        } catch (e) {
          send(res, e instanceof NotFoundError ? 404 : 500, { error: errorText(e) });
        }
        return;
      }
      if (pathname === "/ssh-list") {
        try {
          send(res, 200, await b.vault.sshList(signal));
        } catch (e) {
          send(res, e instanceof VaultLockedError ? 423 : 500, { error: errorText(e) });
        }
        return;
      }
      if (pathname === "/list" || pathname === "/search") {
        const kw = String(u.searchParams.get("q") || "").trim().toLowerCase();
        const fresh = forceFlag(u.searchParams.get("fresh"));
        let items: any[];
        try {
          items = await b.vault.listing(false, fresh ? 0 : 300);
        } catch (e) {
          send(res, 500, { error: errorText(e) });
          return;
        }
        if (pathname === "/search" && kw) {
          items = items.filter((r) =>
            `${r.path} ${r.title} ${r.username} ${r.url}`.toLowerCase().includes(kw),
          );
        }
        try {
          items = await b.describeItems(items);
        } catch {
          /* metadata failure must not break listing */
        }
        b.audit({ action: pathname.slice(1), q: kw, n: items.length, notes: false });
        send(res, 200, { count: items.length, items });
        return;
      }
      send(res, 404, { error: `未知路径 ${pathname}` });
      return;
    }

    if (req.method !== "POST") {
      send(res, 405, { error: "method not allowed" });
      return;
    }
    const body = await readBody(req);
    const noUnlock = [
      "/unlock", "/lock", "/forget", "/shutdown", "/audit/verify", "/approvals/decide",
      "/reload", "/policy", "/grants/revoke", "/database",
    ];
    if (!noUnlock.includes(pathname) && !needUnlocked()) return;

    if (pathname === "/policy") {
      try {
        const result = await b.updateSettings(body, loadConfig);
        const changed: Record<string, any> = {};
        for (const sec of ["policy", "security"]) {
          changed[sec] = {};
          for (const k of [
            "host_enforcement", "approve_unknown_hosts", "approval_mode",
            "idle_lock_minutes", "lock_on_lock_screen", "lock_on_resume", "lock_mode",
          ]) {
            if (result[sec] && k in result[sec]) changed[sec][k] = result[sec][k];
          }
        }
        b.audit({ action: "policy-save", ok: true, changed });
        send(res, 200, result);
      } catch (e) {
        b.audit({ action: "policy-save", ok: false, error: errorText(e) });
        send(res, 400, { ok: false, error: errorText(e) });
      }
      return;
    }
    if (pathname === "/database") {
      try {
        const result = await b.setDatabase(String(body.database ?? ""), loadConfig);
        send(res, 200, result);
      } catch (e) {
        b.audit({ action: "database-set", ok: false, error: errorText(e) });
        send(res, e instanceof ValidationError ? 400 : 500, { ok: false, error: errorText(e) });
      }
      return;
    }
    if (pathname === "/grants/revoke") {
      const entry = String(body.entry || "").trim();
      const host = String(body.host || "").trim();
      const action = String(body.action || "").trim() || null;
      if (!entry || !host) {
        send(res, 400, { ok: false, error: "缺少 entry 或 host" });
        return;
      }
      const removed = b.revokeGrants(entry, host, action);
      send(res, 200, { ok: true, removed, grants: b.listGrants() });
      return;
    }
    if (pathname === "/reload") {
      try {
        const result = await b.reloadConfig(loadConfig);
        b.audit({ action: "reload", ok: true, vaultChanged: result.vaultChanged });
        send(res, 200, { ok: true, ...result });
      } catch (e) {
        b.audit({ action: "reload", ok: false, error: errorText(e) });
        send(res, 400, { ok: false, error: errorText(e) });
      }
      return;
    }
    if (pathname === "/approvals/decide") {
      const aid = String(body.id || "").trim();
      const choice = String(body.choice || "").trim().toLowerCase();
      const ok = b.decideApproval(aid, choice);
      b.audit({ action: "approve-decide", id: aid, choice, ok });
      if (ok) send(res, 200, { ok: true });
      else send(res, 404, { ok: false, error: "审批不存在、已处理或 choice 非法" });
      return;
    }
    if (pathname === "/unlock") {
      const pw = String(body.password || "");
      const sec = b.cfg?.security || {};
      const sessionMode = sec.lock_mode === "dsh_session";
      const requestedRemember = Boolean(body.remember);
      // Never persist the master password in session-keep-unlocked mode:
      // DSH restart must start locked and require a fresh human unlock.
      const remember = requestedRemember && !sessionMode;
      const now = Date.now() / 1000;
      if (b.lockoutUntil && now < b.lockoutUntil) {
        send(res, 429, { error: `尝试过多，请 ${Math.floor(b.lockoutUntil - now) + 1} 秒后再试` });
        return;
      }
      if (b.vault.isLocked() || remember) {
        if (!pw) {
          send(res, 400, { error: "缺少 password" });
          return;
        }
        try {
          await b.vault.doUnlock(pw, remember);
        } catch {
          b.unlockFailures++;
          const maxa = Math.floor(Number(sec.unlock_max_attempts ?? 5) || 5);
          if (b.unlockFailures >= maxa) {
            b.lockoutUntil = Date.now() / 1000 + Math.floor(Number(sec.unlock_lockout_sec ?? 60) || 60);
            b.unlockFailures = 0;
          }
          b.audit({ action: "unlock", ok: false });
          send(res, 401, { error: "主密码错误或凭证库无法解锁" });
          return;
        }
        b.unlockFailures = 0;
        b.lockoutUntil = 0;
      }
      let remembered = false;
      if (remember && pw) {
        try {
          await b.rememberPassword(pw);
          remembered = true;
        } catch (e) {
          b.audit({ action: "remember", ok: false, error: errorText(e) });
          send(res, 500, { error: `解锁成功，但记住主密码失败：${errorText(e)}` });
          return;
        }
      }
      b.audit({ action: remember ? "unlock+remember" : "unlock", ok: true });
      send(res, 200, {
        ok: true,
        locked: b.vault.isLocked(),
        remembered: sessionMode ? false : remembered || fs.existsSync(b.masterFile),
        remember_ignored: sessionMode && requestedRemember,
      });
      return;
    }
    if (pathname === "/lock") {
      const changed = b.vault.lock();
      b.grants.clear();
      b.denyAllApprovals();
      b.audit({ action: "lock", changed });
      send(res, 200, {
        ok: true,
        locked: b.vault.isLocked(),
        note: changed ? "" : "密钥文件库（--no-password）没有可锁的秘密",
      });
      return;
    }
    if (pathname === "/forget") {
      try {
        if (fs.existsSync(b.masterFile)) fs.unlinkSync(b.masterFile);
      } catch (e) {
        send(res, 500, { error: errorText(e) });
        return;
      }
      b.audit({ action: "forget" });
      send(res, 200, { ok: true, remembered: false });
      return;
    }
    if (pathname === "/audit/verify") {
      const result = verifyAudit(b.auditLog.auditFile);
      b.audit({ action: "audit-verify", ok: result.ok });
      send(res, 200, result);
      return;
    }
    if (pathname === "/exec") {
      const entry = String(body.entry || "").trim();
      const argv = body.argv || [];
      const useStdin = Boolean(body.stdin_secret);
      if (!entry) {
        send(res, 400, { error: "缺少 entry" });
        return;
      }
      if (entry.startsWith("-")) {
        send(res, 400, { error: "entry 非法" });
        return;
      }
      if (!Array.isArray(argv) || !argv.every((a: unknown) => typeof a === "string")) {
        send(res, 400, { error: "argv 必须是字符串数组" });
        return;
      }
      const problem = validateArgv(b.cfg, argv);
      if (problem) {
        b.audit({ action: "exec", entry, argv, blocked: problem });
        send(res, 403, { error: problem });
        return;
      }
      const [destinations, destError] = extractDestinationsStrict(argv);
      if (destError) {
        b.audit({ action: "exec", entry, argv, blocked: destError });
        send(res, 403, { error: destError });
        return;
      }
      const pol = b.cfg?.policy || {};
      const enforcing = Boolean(pol.approve_unknown_hosts) || pol.host_enforcement === "enforce";
      const prog = progKey(argv[0]);
      if (!destinations.length && (enforcing || prog === "curl")) {
        const why = `无法从 ${prog} 的参数确定目标主机，按 fail-closed 拒绝`;
        b.audit({ action: "exec", entry, argv, blocked: why });
        send(res, 403, { error: why });
        return;
      }
      const vaultRef = b.vault;
      const epoch = vaultRef.epoch;
      for (const dest of destinations) {
        const [allowed, why] = await b.authorizeHost(entry, dest, "exec", argv.join(" ").slice(0, 400), signal);
        if (!allowed) {
          if (signal.aborted) return;
          b.audit({ action: "exec", entry, argv, blocked: why });
          send(res, lockedDenial(why) ? 423 : 403, { error: why });
          return;
        }
      }
      if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
        if (!signal.aborted) send(res, 423, { error: "凭证库在授权或执行前已锁定/换库" });
        return;
      }
      const timeout = Math.floor(Number(b.cfg?.exec?.timeout_sec ?? 60) || 60);
      try {
        const r = await vaultRef.runWithSecret(entry, argv, useStdin, timeout, signal);
        if (signal.aborted) return;
        if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
          b.audit({ action: "exec", entry, argv, error: "凭证库在执行期间已锁定/换库，结果已丢弃" });
          send(res, 423, { error: "凭证库在执行期间已锁定/换库，结果已丢弃" });
          return;
        }
        const out = redactAll(r.stdout, r.sensitive);
        const err = redactAll(r.stderr, r.sensitive);
        b.audit({ action: "exec", entry, argv, rc: r.rc, out_len: out.length, err_len: err.length });
        send(res, 200, { rc: r.rc, stdout: out, stderr: err });
      } catch (e) {
        if (signal.aborted) return;
        if (e instanceof NotFoundError) {
          b.audit({ action: "exec", entry, argv, error: errorText(e) });
          send(res, 404, { error: `条目不存在或无密码字段: ${errorText(e)}` });
        } else if (e instanceof VaultLockedError) {
          send(res, 423, { error: errorText(e) });
        } else if (e instanceof ValidationError) {
          send(res, 400, { error: errorText(e) });
        } else {
          b.audit({ action: "exec", entry, argv, error: errorText(e) });
          send(res, 500, { error: errorText(e) });
        }
      }
      return;
    }
    if (pathname === "/http") {
      const entry = String(body.entry || "").trim();
      const url = String(body.url || "").trim();
      const method = String(body.method || "GET").toUpperCase();
      if (!entry || !url) {
        send(res, 400, { error: "缺少 entry 或 url" });
        return;
      }
      if (
        entry.startsWith("-") ||
        !/^https?:\/\//i.test(url) ||
        !["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(method)
      ) {
        send(res, 400, { error: "entry 非法，或只支持 http/https URL 与常见 HTTP 方法" });
        return;
      }
      const host = urlHost(url);
      if (!host) {
        send(res, 400, { error: "URL 解析不出主机" });
        return;
      }
      const [allowed, why] = await b.authorizeHost(entry, host, "http", `${method} ${url}`, signal);
      if (!allowed) {
        if (signal.aborted) return;
        b.audit({ action: "http", entry, method, host, blocked: why });
        send(res, lockedDenial(why) ? 423 : 403, { error: why });
        return;
      }
      const vaultRef = b.vault;
      const epoch = vaultRef.epoch;
      if (vaultRef.isLocked()) {
        send(res, 423, { error: "凭证库已锁定：请在 DSH 侧栏「凭证桥」面板解锁（或运行 kp unlock）" });
        return;
      }
      let secret: string;
      try {
        secret = await vaultRef.secret(entry, signal);
      } catch (e) {
        if (signal.aborted) return;
        if (e instanceof NotFoundError) send(res, 404, { error: `条目不存在或无密码字段: ${errorText(e)}` });
        else if (e instanceof VaultLockedError) send(res, 423, { error: errorText(e) });
        else send(res, 500, { error: errorText(e) });
        return;
      }
      if (signal.aborted) return;
      if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
        send(res, 423, { error: "凭证库已锁定" });
        return;
      }
      let username = "";
      try {
        username = String((await vaultRef.findItem(entry))?.username || "");
      } catch {
        username = "";
      }
      if (signal.aborted) return;
      if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
        send(res, 423, { error: "凭证库已锁定" });
        return;
      }
      const sensitive = [secret];
      const headers: Record<string, string> = {};
      const rawHeaders = body.headers ?? {};
      if (!rawHeaders || typeof rawHeaders !== "object" || Array.isArray(rawHeaders)) {
        send(res, 400, { error: "headers 必须是对象" });
        return;
      }
      for (const [k, v] of Object.entries(rawHeaders)) {
        headers[String(k)] = String(v).replaceAll("{secret}", secret).replaceAll("{username}", username);
      }
      const auth = String(body.auth || "none").toLowerCase();
      if (!["none", "bearer", "basic"].includes(auth)) {
        send(res, 400, { error: "auth 只能是 none / bearer / basic" });
        return;
      }
      if (auth === "bearer") headers.Authorization = "Bearer " + secret;
      else if (auth === "basic") {
        const token = Buffer.from(`${username}:${secret}`, "utf8").toString("base64");
        headers.Authorization = "Basic " + token;
        sensitive.push(token);
      }
      let dataBytes: Buffer | null = null;
      if (body.body !== undefined && body.body !== null) {
        if (body.body_base64) {
          const b64 = String(body.body);
          if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
            send(res, 400, { error: "body_base64 不是合法 base64" });
            return;
          }
          dataBytes = Buffer.from(b64, "base64");
          sensitive.push(b64.trim());
        } else {
          const text = String(body.body).replaceAll("{secret}", secret).replaceAll("{username}", username);
          dataBytes = Buffer.from(text, "utf8");
        }
      }
      const hcfg = b.cfg?.http || {};
      let timeoutSec = Number(body.timeout_sec ?? hcfg.timeout_sec ?? 60);
      if (!Number.isFinite(timeoutSec)) timeoutSec = 60;
      timeoutSec = Math.max(1, Math.min(timeoutSec, 300));
      const limit = Math.floor(Number(hcfg.max_response_bytes ?? 2_000_000) || 2_000_000);
      const follow = Boolean(body.follow_redirects);
      const op = vaultRef.beginOperation();
      const forwardAbort = () => op.abort();
      if (signal.aborted) op.abort();
      else signal.addEventListener("abort", forwardAbort, { once: true });
      try {
        const result = await performHttp({
          url: new URL(url),
          method,
          headers,
          body: dataBytes,
          timeoutMs: timeoutSec * 1000,
          limit,
          follow,
          signal: op.signal,
        });
        if (signal.aborted) return;
        if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
          b.audit({ action: "http", entry, method, host, error: "凭证库已锁定（请求已中止）" });
          send(res, 423, { error: "凭证库已锁定" });
          return;
        }
        let ctype = "";
        for (const [k, v] of result.headers) if (k.toLowerCase() === "content-type") ctype = v;
        const m = /charset=([\w-]+)/i.exec(ctype);
        const charset = (m ? m[1] : "utf-8").toLowerCase();
        let textOut: string;
        try {
          textOut = new TextDecoder(charset).decode(result.raw);
        } catch {
          textOut = result.raw.toString("utf8");
        }
        textOut = redactAll(textOut, sensitive);
        const headersOut = result.headers.map(([k, v]) => [k, redactAll(v, sensitive)] as [string, string]);
        b.audit({
          action: "http", entry, method, host, status: result.status,
          out_len: textOut.length, truncated: result.truncated,
        });
        send(res, 200, {
          ok: true,
          status: result.status,
          headers: headersOut,
          body: textOut,
          truncated: result.truncated,
        });
      } catch (e) {
        if (signal.aborted) return;
        if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
          b.audit({ action: "http", entry, method, host, error: "凭证库已锁定（请求已中止）" });
          send(res, 423, { error: "凭证库已锁定" });
          return;
        }
        b.audit({ action: "http", entry, method, host, error: errorText(e) });
        send(res, 502, { error: `请求失败: ${errorText(e)}` });
      } finally {
        signal.removeEventListener("abort", forwardAbort);
        vaultRef.endOperation(op);
      }
      return;
    }
    if (pathname === "/secret") {
      // Loopback + bearer token + unlocked vault only. This is an internal
      // integration endpoint for trusted local consumers such as
      // jdbc-mcp-guard; it is deliberately NOT exposed as a DSH tool, slash
      // command or CLI verb. The returned password is never written to audit.
      const entry = String(body.entry || "").trim();
      const consumer = String(body.consumer || "").trim().slice(0, 80) || "unknown";
      const connection = String(body.connection || "").trim().slice(0, 120);
      const host = String(body.host || "").trim().slice(0, 200);
      const blockedAudit = (why: string): void => {
        b.audit({ action: "secret-release", entry, consumer, connection, host, ok: false, error: why });
      };
      if (b.cfg?.security?.allow_secret_release === false) {
        blockedAudit("disabled");
        send(res, 403, { error: "凭证密码释放已被禁用（config.json security.allow_secret_release=false）" });
        return;
      }
      if (!entry || entry.startsWith("-")) {
        send(res, 400, { error: "缺少或非法 entry" });
        return;
      }
      // Per-entry opt-in: only entry names/paths explicitly listed by the
      // human in config.json may have their password released. Anything else
      // is denied even when the global switch is on (the default list is empty).
      const allowRaw = b.cfg?.security?.secret_release_entries;
      const allowList = Array.isArray(allowRaw)
        ? allowRaw.filter((x: unknown): x is string => typeof x === "string").map((x: string) => x.trim()).filter(Boolean)
        : [];
      if (!allowList.includes(entry)) {
        blockedAudit("not-allowlisted");
        send(res, 403, {
          error:
            "该条目未允许释放密码：请把条目名/路径加入 config.json 的 security.secret_release_entries 白名单（默认空 = 全部拒绝）",
        });
        return;
      }
      const vaultRef = b.vault;
      const epoch = vaultRef.epoch;
      try {
        const secret = await vaultRef.secret(entry, signal);
        if (signal.aborted) return;
        if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
          blockedAudit("locked");
          send(res, 423, { error: "凭证库已锁定" });
          return;
        }
        // Credential release is fail-closed on audit: if the success record
        // cannot be written, do not hand the password back at all.
        const audited = b.audit({ action: "secret-release", entry, consumer, connection, host, ok: true });
        if (audited === false) {
          send(res, 500, { error: "审计日志写入失败，已拒绝释放密码（fail-closed）" });
          return;
        }
        res.setHeader("Cache-Control", "no-store");
        send(res, 200, { ok: true, entry, password: secret });
      } catch (e) {
        if (signal.aborted) return;
        if (e instanceof NotFoundError) {
          blockedAudit("not-found");
          send(res, 404, { error: `条目不存在或无密码字段: ${errorText(e)}` });
        } else if (e instanceof VaultLockedError) {
          blockedAudit("locked");
          send(res, 423, { error: errorText(e) });
        } else if (e instanceof ValidationError) {
          blockedAudit("invalid");
          send(res, 400, { error: errorText(e) });
        } else {
          blockedAudit("error");
          send(res, 500, { error: errorText(e) });
        }
      }
      return;
    }
    if (pathname === "/mkdir") {
      if (!writeGuard()) return;
      try {
        const result = await b.vault.mkdir(String(body.group || ""));
        b.audit({ action: "mkdir", group: result.group, created: result.created });
        send(res, 200, result);
      } catch (e) {
        send(res, e instanceof ValidationError ? 400 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/add") {
      if (!writeGuard()) return;
      try {
        const result = await b.vault.addEntry({
          group: String(body.group || ""),
          title: String(body.title || ""),
          username: String(body.username || ""),
          password: body.password || null,
          url: String(body.url || ""),
          notes: String(body.notes || ""),
        });
        b.audit({ action: "add", path: result.path });
        send(res, 200, result);
      } catch (e) {
        send(res, e instanceof ValidationError ? 400 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/edit") {
      if (!writeGuard()) return;
      const entry = String(body.entry || "").trim();
      if (!entry) {
        send(res, 400, { error: "缺少 entry" });
        return;
      }
      const fields: any = {};
      for (const k of ["title", "username", "url", "notes"]) if (k in body) fields[k] = String(body[k]);
      if (body.password) fields.password = String(body.password);
      try {
        const result = await b.vault.editEntry(entry, fields);
        b.audit({ action: "edit", entry, fields: Object.keys(fields).sort() });
        send(res, 200, result);
      } catch (e) {
        send(res, e instanceof ValidationError ? 400 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/attach") {
      if (!writeGuard()) return;
      const entry = String(body.entry || "").trim();
      const src = String(body.path || "").trim();
      if (!entry || !src) {
        send(res, 400, { error: "缺少 entry 或 path" });
        return;
      }
      try {
        const result = await b.vault.attach(entry, src, body.name);
        b.audit({ action: "attach", entry, attachment: result.attachment, bytes: result.bytes });
        send(res, 200, result);
      } catch (e) {
        send(res, e instanceof ValidationError ? 400 : e instanceof NotFoundError ? 404 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/ssh-load") {
      const entry = String(body.entry || "").trim();
      const att = body.attachment || null;
      if (!entry || entry.startsWith("-")) {
        send(res, 400, { error: "缺少或非法 entry" });
        return;
      }
      try {
        const result = await b.vault.sshLoad(entry, att, signal);
        if (signal.aborted) return;
        b.audit({ action: "ssh-load", entry, attachment: result.attachment, total: result.total });
        send(res, 200, result);
      } catch (e) {
        if (signal.aborted) return;
        b.audit({ action: "ssh-load", entry, error: errorText(e) });
        send(res, e instanceof NotFoundError ? 404 : e instanceof VaultLockedError ? 423 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/ssh-clear") {
      try {
        const result = await b.vault.sshClear(signal);
        if (signal.aborted) return;
        b.audit({ action: "ssh-clear", rc: result.rc });
        send(res, 200, result);
      } catch (e) {
        if (signal.aborted) return;
        send(res, e instanceof VaultLockedError ? 423 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/shutdown") {
      b.audit({ action: "shutdown", port: b.port });
      send(res, 200, { ok: true, msg: "broker 正在退出" });
      if (shutdown) setTimeout(() => shutdown(), 30).unref?.();
      return;
    }
    if (pathname === "/index") {
      const indexFile = String(b.cfg?.index_file || "");
      if (!indexFile || !path.basename(indexFile)) {
        send(res, 400, { error: "配置里没有 index_file" });
        return;
      }
      try {
        const items = await b.vault.listing(false, 0);
        const md = renderIndex(items, b.vault.db);
        fs.mkdirSync(path.dirname(indexFile), { recursive: true });
        fs.writeFileSync(indexFile, md, "utf8");
        b.audit({ action: "index", file: indexFile, n: items.length });
        send(res, 200, { ok: true, file: indexFile, count: items.length });
      } catch (e) {
        send(res, 500, { error: `写入失败: ${errorText(e)}` });
      }
      return;
    }
    send(res, 404, { error: `未知路径 ${pathname}` });
  } catch (e) {
    send(res, 500, { error: errorText(e) });
  }
}

function nowMono(b: Broker): number {
  return Number(process.hrtime.bigint()) / 1e9;
}
