import { spawn } from "node:child_process";

export interface RunResult {
  rc: number;
  stdout: Buffer;
  stderr: Buffer;
  timedOut?: boolean;
  notFound?: boolean;
  error?: string;
}

export interface RunOptions {
  input?: Buffer | string;
  timeoutMs?: number;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  maxBuffer?: number;
}

/** Spawn a child without a shell, capture stdout/stderr as buffers, enforce timeout. */
export function runProcess(exe: string, args: string[], opts: RunOptions = {}): Promise<RunResult> {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(exe, args, {
        cwd: opts.cwd,
        env: opts.env ?? process.env,
        windowsHide: true,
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
    const finish = (r: RunResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(r);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill();
      } catch {
        /* ignore */
      }
      // Give the process a moment to exit, then settle with timeout status.
      setTimeout(() => {
        finish({ rc: 124, stdout: Buffer.concat(out), stderr: Buffer.concat(err), timedOut: true, error: "timeout" });
      }, 750).unref();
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
      if (timedOut) {
        finish({ rc: 124, stdout: Buffer.concat(out), stderr: Buffer.concat(err), timedOut: true, error: "timeout" });
      } else {
        finish({ rc: code ?? 1, stdout: Buffer.concat(out), stderr: Buffer.concat(err) });
      }
    });
    if (opts.input !== undefined) child.stdin.end(opts.input);
    else child.stdin.end();
  });
}
