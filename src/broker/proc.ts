import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";

export interface RunResult {
  rc: number;
  stdout: Buffer;
  stderr: Buffer;
  timedOut?: boolean;
  aborted?: boolean;
  notFound?: boolean;
  error?: string;
}

export interface RunOptions {
  input?: Buffer | string;
  timeoutMs?: number;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  maxBuffer?: number;
  /** Cooperative cancellation: kills the child and settles as aborted. */
  signal?: AbortSignal;
}

/** Spawn a child without a shell, capture stdout/stderr as buffers, enforce timeout. */
export function runProcess(exe: string, args: string[], opts: RunOptions = {}): Promise<RunResult> {
  return new Promise((resolve) => {
    if (opts.signal?.aborted) {
      // Never spawn work for an already-cancelled caller.
      resolve({ rc: 130, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), aborted: true, error: "aborted" });
      return;
    }
    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn(exe, args, {
        cwd: opts.cwd,
        env: opts.env ?? process.env,
        windowsHide: true,
        // POSIX: own process group so cancellation can kill descendants too.
        detached: process.platform !== "win32",
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch (e: any) {
      resolve({ rc: 127, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), notFound: true, error: String(e?.message || e) });
      return;
    }
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    const limit = opts.maxBuffer ?? 64 * 1024 * 1024;
    let total = 0;
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let timer: NodeJS.Timeout | undefined;
    let killFallback: NodeJS.Timeout | undefined;
    let directKill: NodeJS.Timeout | undefined;
    const finish = (r: RunResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(killFallback);
      clearTimeout(directKill);
      opts.signal?.removeEventListener("abort", onAbort);
      resolve(r);
    };
    const killTree = () => {
      if (!child.pid) {
        try {
          child.kill();
        } catch {
          /* ignore */
        }
        return;
      }
      if (process.platform === "win32") {
        // `taskkill /T /F` walks and kills the whole tree, but spawning it
        // synchronously blocked the broker event loop for up to its 2.5s
        // timeout (a timed-out credential child could stall every HTTP
        // request). Run it asynchronously and terminate the direct child
        // shortly after so timeout/abort still settles promptly when
        // taskkill is missing, slow or already done.
        const pid = child.pid;
        try {
          const killer = spawn("taskkill", ["/pid", String(pid), "/T", "/F"], {
            windowsHide: true,
            stdio: "ignore",
          });
          killer.on("error", () => {
            /* direct kill below is the fallback */
          });
          killer.unref();
        } catch {
          /* fall through to direct kill */
        }
        directKill = setTimeout(() => {
          try {
            child.kill();
          } catch {
            /* already exited */
          }
        }, 250);
        directKill.unref?.();
        return;
      }
      const signalGroup = (signal: NodeJS.Signals) => {
        try {
          process.kill(-child.pid!, signal);
        } catch {
          try {
            child.kill(signal);
          } catch {
            /* already exited */
          }
        }
      };
      signalGroup("SIGTERM");
      // A process that traps SIGTERM must not keep the credential-bearing
      // command alive: force-kill its whole group shortly afterwards.
      const hardKill = setTimeout(() => {
        if (!settled) signalGroup("SIGKILL");
      }, 500);
      hardKill.unref?.();
    };
    const armKillFallback = (result: () => RunResult) => {
      if (killFallback) return;
      // Normally `close` arrives right after the tree is killed. This is only
      // a last-resort guard against a stuck child/killer so callers never hang;
      // it is deliberately longer than the old 750 ms fire-and-forget settle.
      killFallback = setTimeout(() => finish(result()), 3000);
      killFallback.unref?.();
    };
    function onAbort(): void {
      if (settled || aborted) return;
      aborted = true;
      killTree();
      armKillFallback(() => ({
        rc: 130, stdout: Buffer.concat(out), stderr: Buffer.concat(err), aborted: true, error: "aborted",
      }));
    }
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    if (opts.signal?.aborted) {
      onAbort();
    }
    timer = setTimeout(() => {
      timedOut = true;
      killTree();
      armKillFallback(() => ({
        rc: 124, stdout: Buffer.concat(out), stderr: Buffer.concat(err), timedOut: true, error: "timeout",
      }));
    }, opts.timeoutMs ?? 60_000);
    child.stdout.on("data", (d: Buffer) => {
      total += d.length;
      if (total <= limit) out.push(d);
    });
    child.stderr.on("data", (d: Buffer) => {
      total += d.length;
      if (total <= limit) err.push(d);
    });
    // A child may exit before consuming stdin (bad args, missing vault, early
    // error). EPIPE/EOF on stdin must never become an uncaught broker crash.
    child.stdin.on("error", () => {
      /* child closed stdin early; exit code/stderr carries the real error */
    });
    child.on("error", (e: NodeJS.ErrnoException) => {
      const notFound = e?.code === "ENOENT";
      finish({
        rc: notFound ? 127 : 126,
        stdout: Buffer.concat(out),
        stderr: Buffer.concat(err),
        notFound,
        error: String(e?.message || e),
      });
    });
    child.on("close", (code) => {
      if (aborted) {
        finish({ rc: 130, stdout: Buffer.concat(out), stderr: Buffer.concat(err), aborted: true, error: "aborted" });
      } else if (timedOut) {
        finish({ rc: 124, stdout: Buffer.concat(out), stderr: Buffer.concat(err), timedOut: true, error: "timeout" });
      } else {
        finish({ rc: code ?? 1, stdout: Buffer.concat(out), stderr: Buffer.concat(err) });
      }
    });
    if (opts.input !== undefined) child.stdin.end(opts.input);
    else child.stdin.end();
  });
}
