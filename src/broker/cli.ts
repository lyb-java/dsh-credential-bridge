#!/usr/bin/env node
// kp — native Node CLI for the local credential broker (same HTTP API as before).
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { spawnSync } from "node:child_process";
import { loadConfig } from "./config";
import { expandVars, nodePackageRoot, resolveConfig, resolveStateDir } from "../shared/state";

const HELP = `kp —— kp-broker 的命令行客户端（Node 原生）

  kp status                              看 broker 是否在跑
  kp stop                                让 broker 退出（清掉内存里的主密码）
  kp unlock [--remember] [--password-stdin]   解锁（--remember 用 DPAPI 记住主密码）
  kp remember [--password-stdin]         解锁并用 DPAPI 记住主密码
  kp lock                                立即锁定（清内存主密码，AI 调用将 423）
  kp forget                              删除已记住的主密码（master.dpapi）
  kp list [--json]                       列全部条目（条目名 / 用户名 / URL）
  kp search <关键词> [--json]             过滤
  kp index                               重新生成索引 Markdown（config.index_file）
  kp http <条目> <url> [--method M] [--auth bearer|basic|none] [--header 'K: V']
         [--data D | --data-base64 B] [--follow] [--timeout N] [--json]
  kp totp <条目> [--json]                 取当前 TOTP 一次性码（不回种子）
  kp audit [tail [N]] | kp audit verify  看审计 / 校验哈希链
  kp autostart on|off|status             登录自启快捷方式（启动文件夹，默认不启用）
  kp ssh-load <条目> [--attachment 名字]   把该条目附件里的私钥载入 ssh-agent
  kp ssh-list / kp ssh-clear              列出 / 清空 ssh-agent
  kp ssh -- <ssh 参数...>                 直通 OpenSSH（能走 agent）
  kp exec <条目> [--stdin-secret] -- <命令...>   用该条目的密码执行白名单命令
  kp mkdir / add / edit / attach / attachments / askpw

密码占位符：命令参数里写 {secret}，broker 会替换成真实密码。
主密码只在内存中；切记不要用 -v/--trace 等会回显凭据的参数。
`;

class ExitError extends Error {
  constructor(public code: number) {
    super("exit");
  }
}

const ROOT = nodePackageRoot(import.meta.url);
const stateDir = resolveStateDir();
const configPath = resolveConfig({ packageRoot: ROOT }).configPath;

function readCfg(): any {
  try {
    return loadConfig(configPath);
  } catch {
    try {
      return JSON.parse(fs.readFileSync(configPath, "utf8"));
    } catch {
      return {};
    }
  }
}

function baseUrl(cfg: any): string {
  const host = process.env.KP_HOST || cfg.host || "127.0.0.1";
  const port = process.env.KP_PORT || cfg.port || 18765;
  return `http://${host}:${port}`;
}

function token(): string {
  try {
    const t = fs.readFileSync(path.join(stateDir, "token"), "utf8").trim();
    if (t) return t;
  } catch {
    /* missing */
  }
  process.stderr.write(`找不到 token：${path.join(stateDir, "token")}\nbroker 还没启动过？先在 DSH 侧栏「凭证桥」面板点「启动 broker」\n`);
  throw new ExitError(2);
}

function call(apiPath: string, payload?: unknown, timeoutMs = 120_000): Promise<any> {
  const cfg = readCfg();
  const url = new URL(apiPath, baseUrl(cfg));
  const tok = token();
  const headers: Record<string, string> = { Authorization: "Bearer " + tok };
  const body = payload === undefined ? null : Buffer.from(JSON.stringify(payload), "utf8");
  if (body) {
    headers["Content-Type"] = "application/json; charset=utf-8";
    headers["Content-Length"] = String(body.length);
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (message: string, code: number) => {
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
        method: payload === undefined ? "GET" : "POST",
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (d: Buffer) => chunks.push(d));
        res.on("end", () => {
          if (settled) return;
          settled = true;
          const text = Buffer.concat(chunks).toString("utf8");
          let obj: any;
          try {
            obj = text ? JSON.parse(text) : {};
          } catch {
            obj = { error: text || `HTTP ${res.statusCode}` };
          }
          const status = res.statusCode || 0;
          if (status < 200 || status >= 300) {
            process.stderr.write("错误: " + String(obj.error ?? obj) + "\n");
            reject(new ExitError(1));
            return;
          }
          resolve(obj);
        });
        // Broker killed / connection dropped mid-body: settle cleanly instead
        // of leaving the CLI hanging forever.
        const incomplete = (message: string) => fail("错误: " + message + "\n", 1);
        res.on("aborted", () => incomplete("broker 响应被中止（连接提前关闭）"));
        res.on("error", (e: Error) => incomplete("broker 响应中断：" + String(e?.message || e)));
        res.on("close", () => {
          if (!res.complete) incomplete("broker 响应不完整（连接提前关闭）");
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("请求超时")));
    req.on("error", (e: any) => {
      if (settled) return;
      fail(
        `连不上 broker（${url.origin}）：${e?.message || e}\n先启动 broker（DSH 侧栏「凭证桥」面板，或 node lib/broker.js）\n`,
        2,
      );
    });
    if (body) req.write(body);
    req.end();
  });
}

function out(s = ""): void {
  process.stdout.write(s + "\n");
}

function err(s: string): void {
  process.stderr.write(s + "\n");
}

function firstLine(): Promise<string> {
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

async function hiddenPassword(promptText: string): Promise<string> {
  if (!process.stdin.isTTY) return await firstLine();
  process.stderr.write(promptText);
  const stdin = process.stdin;
  stdin.setRawMode(true);
  stdin.resume();
  stdin.setEncoding("utf8");
  return await new Promise<string>((resolve) => {
    let value = "";
    const done = (code?: number) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener("data", onData);
      process.stderr.write("\n");
      if (code !== undefined) {
        process.exitCode = code;
        resolve("");
      } else resolve(value);
    };
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") {
          done();
          return;
        }
        if (ch === "\u0003") {
          done(130);
          return;
        }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else value += ch;
      }
    };
    stdin.on("data", onData);
  });
}

function displayWidth(s: string): number {
  let w = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0) || 0;
    const wide =
      (cp >= 0x1100 && cp <= 0x115f) ||
      (cp >= 0x2e80 && cp <= 0xa4cf) ||
      (cp >= 0xac00 && cp <= 0xd7a3) ||
      (cp >= 0xf900 && cp <= 0xfaff) ||
      (cp >= 0xfe30 && cp <= 0xfe6f) ||
      (cp >= 0xff00 && cp <= 0xff60) ||
      (cp >= 0xffe0 && cp <= 0xffe6) ||
      cp >= 0x1f300;
    w += wide ? 2 : 1;
  }
  return w;
}

function pad(s: string, w: number): string {
  return s + " ".repeat(Math.max(0, w - displayWidth(s)));
}

function table(items: any[]): void {
  if (!items.length) {
    out("（无条目）");
    return;
  }
  const w1 = Math.max(...items.map((r) => displayWidth(String(r.path || ""))), 4);
  const w2 = Math.max(...items.map((r) => displayWidth(String(r.username || ""))), 6);
  out(`${pad("条目", w1)}  ${pad("用户名", w2)}  URL`);
  out(`${"-".repeat(w1)}  ${"-".repeat(w2)}  ---`);
  for (const r of items) out(`${pad(String(r.path || ""), w1)}  ${pad(String(r.username || ""), w2)}  ${r.url || ""}`);
}

async function askPassword(entry: string): Promise<number> {
  const pw = await hiddenPassword(`为「${entry}」设置密码（不回显，直接写入 kdbx）：`);
  if (!pw) {
    out("已取消（密码未修改）");
    return 1;
  }
  const r = await call("/edit", { entry, password: pw });
  out(`已写入：${r.entry}`);
  return 0;
}

function autostart(rest: string[]): Promise<number> {
  const action = rest[0] || "status";
  const lnk = path.join(
    process.env.APPDATA || os.homedir(),
    "Microsoft",
    "Windows",
    "Start Menu",
    "Programs",
    "Startup",
    "KP-Broker.lnk",
  );
  if (action === "status") {
    const ok = fs.existsSync(lnk);
    out(ok ? "已启用登录自启：" + lnk : "未启用登录自启");
    return Promise.resolve(ok ? 0 : 1);
  }
  if (action === "off") {
    if (fs.existsSync(lnk)) {
      try {
        fs.unlinkSync(lnk);
        out("已删除登录自启快捷方式");
        return Promise.resolve(0);
      } catch (e: any) {
        err(String(e?.message || e));
        return Promise.resolve(1);
      }
    }
    out("未启用登录自启");
    return Promise.resolve(0);
  }
  if (action !== "on") {
    err("用法: kp autostart on|off|status");
    return Promise.resolve(1);
  }
  if (process.platform !== "win32") {
    err("登录自启快捷方式仅 Windows 支持");
    return Promise.resolve(1);
  }
  const brokerJs = path.join(ROOT, "lib", "broker.js");
  if (!fs.existsSync(brokerJs)) {
    err(`找不到内置 broker：${brokerJs}`);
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
    KP_AUTOSTART_WD: path.dirname(brokerJs),
    KP_AUTOSTART_LNK: lnk,
  };
  const ps =
    "$ws = New-Object -ComObject WScript.Shell; " +
    "$s = $ws.CreateShortcut($env:KP_AUTOSTART_LNK); " +
    "$s.TargetPath = $env:KP_AUTOSTART_TARGET; " +
    "$s.Arguments = $env:KP_AUTOSTART_ARGS; " +
    "$s.WorkingDirectory = $env:KP_AUTOSTART_WD; " +
    "$s.WindowStyle = 7; $s.Description = 'kp-broker credential bridge'; $s.Save()";
  const r = spawnSync("powershell", ["-NoProfile", "-NonInteractive", "-Command", ps], { env, encoding: "utf8" });
  if (r.status !== 0 || !fs.existsSync(lnk)) {
    err((r.stdout || "") + (r.stderr || ""));
    err("创建登录自启快捷方式失败");
    return Promise.resolve(1);
  }
  out("已创建登录自启快捷方式：" + lnk + "\n（下次登录生效；broker 优先用已记住的 DPAPI 主密码自动解锁，否则保持锁定，需要 kp unlock）");
  return Promise.resolve(0);
}

async function main(argv: string[]): Promise<number> {
  if (!argv.length || ["-h", "--help", "help"].includes(argv[0])) {
    out(HELP.trim());
    return 0;
  }
  const cmd = argv[0];
  let rest = argv.slice(1);

  if (cmd === "stop") {
    out(JSON.stringify(await call("/shutdown", {}, 15_000), null, 2));
    return 0;
  }
  if (cmd === "status") {
    out(JSON.stringify(await call("/health", undefined, 15_000), null, 2));
    return 0;
  }
  if (cmd === "lock") {
    out(JSON.stringify(await call("/lock", {}), null, 2));
    return 0;
  }
  if (cmd === "unlock" || cmd === "remember") {
    const remember = cmd === "remember" || rest.includes("--remember");
    rest = rest.filter((a) => a !== "--remember" && a !== "--password-stdin");
    const pw = argv.includes("--password-stdin")
      ? await firstLine()
      : await hiddenPassword("KeePassXC 主密码（不回显）: ");
    if (!pw) {
      err("已取消");
      return 1;
    }
    out(JSON.stringify(await call("/unlock", { password: pw, remember }, 60_000), null, 2));
    return 0;
  }
  if (cmd === "forget") {
    out(JSON.stringify(await call("/forget", {}), null, 2));
    return 0;
  }
  if (cmd === "totp") {
    if (!rest.length) {
      err("用法: kp totp <条目> [--json]");
      return 1;
    }
    const asJson = rest.includes("--json");
    const entry = rest.filter((a) => a !== "--json").join(" ");
    const r = await call("/totp?" + new URLSearchParams({ entry }).toString(), undefined, 30_000);
    if (asJson) out(JSON.stringify(r, null, 2));
    else out(`${r.code}  (剩余 ${r.remaining} 秒)`);
    return 0;
  }
  if (cmd === "http") {
    if (rest.length < 2) {
      err("用法: kp http <条目> <url> [--method M] [--data D] [--header 'K: V'] [--auth bearer|basic|none] [--json]");
      return 1;
    }
    const entry = rest[0];
    const url = rest[1];
    const payload: any = { entry, url, method: "GET", headers: {}, auth: "none" };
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
          err(`--header 需要 'K: V' 形式: ${kv}`);
          return 1;
        }
        payload.headers[kv.slice(0, idx).trim()] = kv.slice(idx + 1).trim();
        i += 2;
      } else {
        err(`未知参数: ${a}`);
        return 1;
      }
    }
    const r = await call("/http", payload, (Number(payload.timeout_sec) || 60) * 1000 + 15_000);
    if (asJson) {
      out(JSON.stringify(r, null, 2));
      return 0;
    }
    if (r.body !== undefined && r.body !== null) {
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
      const r = await call("/audit?" + new URLSearchParams({ tail: String(n) }).toString(), undefined, 15_000);
      for (const it of r.items || []) out(JSON.stringify(it));
      return 0;
    }
    if (rest[0] === "verify" || rest[0] === "check") {
      const r = await call("/audit/verify", {}, 30_000);
      out(JSON.stringify(r, null, 2));
      return r.ok ? 0 : 1;
    }
    err("用法: kp audit [tail [N]] | kp audit verify");
    return 1;
  }
  if (cmd === "autostart") return await autostart(rest);
  if (cmd === "list" || cmd === "search") {
    const asJson = rest.includes("--json");
    rest = rest.filter((a) => a !== "--json");
    let r: any;
    if (cmd === "search") {
      if (!rest.length) {
        err("用法: kp search <关键词>");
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
      out(`共 ${r.count || 0} 条`);
    }
    return 0;
  }
  if (cmd === "attachments") {
    if (!rest.length) {
      err("用法: kp attachments <条目>");
      return 1;
    }
    const r = await call("/attachments?entry=" + encodeURIComponent(rest.join(" ")));
    for (const it of r.items || []) out(`${it.name}  (${it.bytes} B)`);
    out(`共 ${r.count || 0} 个附件`);
    return 0;
  }
  if (cmd === "mkdir") {
    if (!rest.length) {
      err("用法: kp mkdir <分组>");
      return 1;
    }
    out(JSON.stringify(await call("/mkdir", { group: rest.join(" ") }), null, 2));
    return 0;
  }
  if (cmd === "add" || cmd === "edit") {
    const opts: any = {};
    const positional: string[] = [];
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
          err(`${a} 缺少值`);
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
        err("用法: kp add <分组>/<标题> [--username U] [--url U] [--notes N] [--password-stdin]");
        return 1;
      }
      const full = positional.join(" ");
      const idx = full.lastIndexOf("/");
      opts.group = idx >= 0 ? full.slice(0, idx) : "";
      opts.title = idx >= 0 ? full.slice(idx + 1) : full;
      const ask = opts.ask;
      delete opts.ask;
      const r = await call("/add", opts);
      out(JSON.stringify(r, null, 2));
      return ask ? await askPassword(r.path) : 0;
    }
    if (!positional.length) {
      err("用法: kp edit <条目> [--title T] [--username U] [--url U] [--notes N] [--password-stdin]");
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
      err("用法: kp askpw <条目>");
      return 1;
    }
    return await askPassword(rest.join(" "));
  }
  if (cmd === "attach") {
    if (rest.length < 2) {
      err("用法: kp attach <条目> <文件> [--name 附件名]");
      return 1;
    }
    const payload: any = { entry: rest[0], path: rest[1] };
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
    const r = await call("/ssh-list", undefined, 30_000);
    if (r.count) for (const k of r.keys || []) out(k);
    else out("（agent 里没有钥匙）");
    return 0;
  }
  if (cmd === "ssh-clear") {
    out(JSON.stringify(await call("/ssh-clear", {}, 30_000), null, 2));
    return 0;
  }
  if (cmd === "ssh-load") {
    let att: string | null = null;
    const ai = rest.indexOf("--attachment");
    if (ai >= 0) {
      if (ai + 1 >= rest.length) {
        err("用法: kp ssh-load <条目> [--attachment <附件名>]");
        return 1;
      }
      att = rest[ai + 1];
      rest = rest.slice(0, ai).concat(rest.slice(ai + 2));
    }
    if (!rest.length) {
      err("用法: kp ssh-load <条目> [--attachment <附件名>]");
      return 1;
    }
    const r = await call("/ssh-load", { entry: rest.join(" "), attachment: att }, 120_000);
    out(`已载入：${r.attachment}  （条目 ${r.entry}）`);
    for (const k of r.added || []) out("  " + k);
    out(`agent 现有钥匙 ${r.total} 把；临时文件已删除: ${r.tmp_removed}`);
    return 0;
  }
  if (cmd === "ssh") {
    const cfg = readCfg();
    const exe = (cfg.ssh && cfg.ssh.ssh) || "ssh";
    const args = rest.length && rest[0] === "--" ? rest.slice(1) : rest;
    const r = spawnSync(exe, args, { stdio: "inherit" });
    return r.status ?? 1;
  }
  if (cmd === "exec") {
    const sep = rest.indexOf("--");
    if (sep < 0) {
      err("用法: kp exec <条目> [--stdin-secret] -- <命令...>");
      return 1;
    }
    const head = rest.slice(0, sep);
    const tail = rest.slice(sep + 1);
    const useStdin = head.includes("--stdin-secret");
    const headClean = head.filter((a) => a !== "--stdin-secret");
    if (!headClean.length || !tail.length) {
      err("用法: kp exec <条目> [--stdin-secret] -- <命令...>");
      return 1;
    }
    const entry = headClean.join(" ");
    const r = await call("/exec", { entry, argv: tail, stdin_secret: useStdin });
    if (r.stdout) process.stdout.write(r.stdout);
    if (r.stderr) process.stderr.write(r.stderr);
    return Number(r.rc ?? 0);
  }
  err(`未知命令: ${cmd}\n用 kp --help 看用法`);
  return 1;
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((e: any) => {
    if (e instanceof ExitError) process.exitCode = e.code;
    else {
      err(String(e?.message || e));
      process.exitCode = 1;
    }
  });

void expandVars;
