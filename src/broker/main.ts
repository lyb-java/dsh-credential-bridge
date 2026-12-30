// Native Node/TypeScript kp-broker entry.
//   node lib/broker.js --config <config.json> [--port N] [--database path]
//                      [--key-file path] [--no-password] [--password-stdin]
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { AuditLog } from "./audit";
import { Broker } from "./broker";
import { loadConfig } from "./config";
import { createBrokerServer } from "./http";
import { startDesktopLockWatcher, desktopApprover, type DesktopLockWatcher } from "./win";
import { Vault } from "./vault";
import { nodePackageRoot, resolveConfig, resolveStateDir } from "../shared/state";

// Exported for unit tests importing lib/broker.js (the HTTP server only starts
// when this file is executed as the process entrypoint).
export { Broker } from "./broker";
export { Vault } from "./vault";
export { AuditLog, verifyAudit } from "./audit";
export { parseExportXml, parseJsonRawNumbers, canonicalJson, redactAll, parseLs } from "./util";
export { validateArgv, extractDestinationsStrict, normHost, urlHost } from "./security";
export { dpapiEntropy, validateVaultPath, atomicWriteConfig, resolveConfig } from "../shared/state";
export { dpapiProtect, dpapiUnprotect } from "./win";
export { loadConfig } from "./config";
export { runProcess } from "./proc";
export { createBrokerServer } from "./http";

interface Args {
  config?: string;
  stateDir?: string;
  database?: string;
  port?: number;
  keyFile?: string;
  noPassword: boolean;
  passwordStdin: boolean;
}

function parseArgs(argv: string[]): Args {
  const out: Args = { noPassword: false, passwordStdin: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} 缺少值`);
      return argv[++i];
    };
    if (a === "--config") out.config = next();
    else if (a === "--state-dir") out.stateDir = next();
    else if (a === "--database") out.database = next();
    else if (a === "--port") out.port = Number(next());
    else if (a === "--key-file") out.keyFile = next();
    else if (a === "--no-password") out.noPassword = true;
    else if (a === "--password-stdin") out.passwordStdin = true;
    else if (a === "-h" || a === "--help") {
      console.log("用法: node lib/broker.js [--config config.json] [--port N] [--database path] [--key-file path] [--no-password] [--password-stdin]");
      process.exit(0);
    } else {
      throw new Error(`未知参数: ${a}`);
    }
  }
  if (out.port !== undefined && (!Number.isInteger(out.port) || out.port <= 0 || out.port > 65535)) {
    throw new Error("--port 非法");
  }
  return out;
}

function firstStdinLine(): Promise<string> {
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

function ensureToken(stateDir: string): string {
  fs.mkdirSync(stateDir, { recursive: true });
  const tokenFile = path.join(stateDir, "token");
  try {
    const current = fs.readFileSync(tokenFile, "utf8").trim();
    if (current) return current;
  } catch {
    /* create below */
  }
  const token = crypto.randomBytes(32).toString("base64url");
  fs.writeFileSync(tokenFile, token, { encoding: "utf8", mode: 0o600 });
  try {
    fs.chmodSync(tokenFile, 0o600);
  } catch {
    /* best effort on Windows */
  }
  return token;
}

async function main(): Promise<number> {
  const args = parseArgs(process.argv.slice(2));
  const packageRoot = nodePackageRoot(import.meta.url);
  const resolved = resolveConfig({ explicitConfig: args.config, stateDir: args.stateDir, packageRoot });
  // Token / DPAPI / audit live in the per-user state directory, the same
  // directory that owns config.json for a fresh install.
  const auditStateDir = resolveStateDir(args.stateDir);
  const cfg = loadConfig(resolved.configPath);
  if (args.database) {
    cfg.database = args.database;
    cfg._database_override = args.database;
  }
  // Match BrokerClient.address() and the documented environment fallback:
  // config file is the base, KP_HOST/KP_PORT override it, CLI --port wins.
  if (process.env.KP_HOST && process.env.KP_HOST.trim()) cfg.host = process.env.KP_HOST.trim();
  if (process.env.KP_PORT) {
    const envPort = Number(process.env.KP_PORT);
    if (!Number.isInteger(envPort) || envPort <= 0 || envPort > 65535) {
      console.error("KP_PORT 非法（需为 1-65535 的整数）");
      return 2;
    }
    cfg.port = envPort;
  }
  if (args.port) cfg.port = args.port;
  cfg._config_path = resolved.configPath;
  const unlockArgs: string[] = [];
  if (args.keyFile) unlockArgs.push("-k", args.keyFile);
  if (args.noPassword) unlockArgs.push("--no-password");

  let vault = new Vault(cfg, unlockArgs, null);
  const token = ensureToken(auditStateDir);
  const auditLog = new AuditLog(auditStateDir);
  const broker = new Broker(cfg, vault, token, auditLog, auditStateDir, desktopApprover);
  // A broker spawned by the DSH Host inherits an IPC channel and this marker.
  // When DSH exits or crashes the pipe closes and `disconnect` shuts us down.
  const managedByDsh = Boolean(process.env.KP_DSH_OWNED === "1" && process.channel);
  broker.owner = { managed: managedByDsh, pid: managedByDsh ? process.ppid : null };

  let unlockedMsg = "";
  let backgroundUnlock = false;
  if (args.noPassword) {
    try {
      const items = await vault.listing(false, 0);
      unlockedMsg = `解锁成功，共 ${items.length} 个条目（密钥文件库）。`;
    } catch (e: any) {
      console.error(`解锁失败: ${e?.message || e}`);
      return 3;
    }
  } else if (args.passwordStdin) {
    const master = await firstStdinLine();
    if (!master) {
      console.error("主密码为空，退出。");
      return 2;
    }
    try {
      await vault.doUnlock(master, true);
      const items = await vault.listing(false, 0);
      unlockedMsg = `解锁成功，共 ${items.length} 个条目。`;
    } catch (e: any) {
      console.error(`解锁失败: ${e?.message || e}`);
      return 3;
    }
  } else {
    // Never block HTTP listen on DPAPI or a Windows Hello prompt: the UI can
    // show "locked" immediately, then observe the background unlock flip.
    // DSH-session lock mode never auto-unlocks: each DSH restart starts locked.
    const masterFile = path.join(auditStateDir, "master.dpapi");
    if (cfg.security?.lock_mode === "dsh_session") {
      // Also purge a stale blob from before this mode was enabled (best effort;
      // auto-unlock is skipped below regardless).
      try {
        if (fs.existsSync(masterFile)) fs.unlinkSync(masterFile);
      } catch {
        /* ignore */
      }
    }
    backgroundUnlock =
      cfg.security?.lock_mode !== "dsh_session" &&
      cfg.security?.auto_unlock !== false &&
      fs.existsSync(masterFile);
    unlockedMsg = backgroundUnlock
      ? "broker 已启动，正在用已记住的主密码（DPAPI）自动解锁…"
      : "凭证库处于锁定状态：在 DSH 侧栏「凭证桥」面板解锁，或运行 kp unlock。";
  }
  console.log(unlockedMsg);

  let watcher: DesktopLockWatcher | null = null;
  const syncWatcher = () => {
    // 会话保持模式下不启动锁屏监听；判断统一走 Broker，避免配置与实现漂移。
    const want = broker.shouldWatchLockScreen();
    if (want && !watcher) {
      watcher = startDesktopLockWatcher(() => {
        try {
          // 回调再次校验当前模式，覆盖热切换配置与已排队锁屏事件的竞态。
          broker.lockOnLockScreen();
        } catch {
          /* ignore */
        }
      });
    } else if (!want && watcher) {
      watcher.stop();
      watcher = null;
    }
  };
  broker.desktopProbe = null;
  broker.onConfigChanged = syncWatcher;
  syncWatcher();

  let server: ReturnType<typeof createBrokerServer> | null = null;
  let closing = false;
  const shutdown = () => {
    if (closing) return;
    closing = true;
    try {
      server?.close();
    } catch {
      /* ignore */
    }
    setTimeout(() => {
      try {
        server?.closeAllConnections?.();
      } catch {
        /* ignore */
      }
    }, 150).unref();
  };
  if (managedByDsh) {
    // Fired when the DSH Host process exits normally, crashes, or is killed:
    // the OS closes the IPC pipe and the broker must not outlive its owner.
    process.on("disconnect", () => {
      console.log("[kp-broker] DSH 宿主已退出（IPC 断开），broker 随之关闭");
      shutdown();
    });
  }
  server = createBrokerServer(broker, shutdown);
  const serverClosed = new Promise<void>((resolve) => server!.once("close", resolve));

  await new Promise<void>((resolve, reject) => {
    const onErr = (e: any) => reject(e);
    server!.once("error", onErr);
    server!.listen(broker.port, broker.host, () => {
      server!.off("error", onErr);
      resolve();
    });
  }).catch((e: any) => {
    console.error(`无法监听 ${broker.host}:${broker.port}: ${e?.message || e}`);
    return undefined;
  });
  if (!server.listening) {
    syncWatcherStop();
    return 1;
  }
  function syncWatcherStop() {
    try {
      watcher?.stop();
    } catch {
      /* ignore */
    }
  }
  console.log(`监听 http://${broker.host}:${broker.port}  （Ctrl+C 停止）`);
  console.log(`审计日志: ${auditLog.auditFile}`);
  console.log(`客户端  : node lib/kp.js status`);
  broker.audit({ action: "start", db: cfg.database, entries: vault.entryCount(), port: broker.port, managed: managedByDsh });

  if (backgroundUnlock) {
    void (async () => {
      const startingVault = broker.vault;
      const startingEpoch = startingVault.epoch;
      const auto = await broker.tryAutoUnlock(null);
      if (auto.note) {
        if (auto.master !== null) console.log(auto.note);
        else console.error(auto.note);
      }
      if (!auto.master) return;
      // If the user unlocked and then explicitly locked (or switched vaults)
      // while DPAPI/Hello was waiting, the stale background attempt must not
      // revive the session. Any lock bumps the epoch, even lock→unlock→lock.
      if (
        broker.vault !== startingVault ||
        startingVault.epoch !== startingEpoch ||
        !broker.vault.isLocked()
      ) {
        return;
      }
      try {
        await broker.vault.doUnlock(auto.master, true);
        const items = await broker.vault.listing(false, 0);
        broker.touch();
        console.log(`解锁成功，共 ${items.length} 个条目。`);
      } catch (e: any) {
        console.error(`[auto-unlock] 已保存的主密码无法解锁（可能改过主密码）: ${e?.message || e}`);
      }
    })();
  }

  const heartbeat = setInterval(() => {
    try {
      broker.autoLockIfIdle();
      broker.checkSessionGuards();
    } catch {
      /* ignore transient probe errors */
    }
  }, 5000);
  heartbeat.unref();
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  await serverClosed;
  clearInterval(heartbeat);
  syncWatcherStop();
  broker.audit({ action: "stop", port: broker.port });
  // A connected IPC channel keeps the Node event loop alive; drop it on a
  // normal /shutdown or SIGTERM so the process actually exits.
  if (managedByDsh) {
    try {
      (process as any).disconnect?.();
    } catch {
      /* pipe already closed (owner gone) */
    }
  }
  return 0;
}

const IS_MAIN = (() => {
  try {
    return path.resolve(process.argv[1] || "") === path.resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (IS_MAIN) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((e: any) => {
      console.error(`[kp-broker] 启动失败: ${e?.stack || e}`);
      process.exitCode = 1;
    });
}
