// Windows OS integration without native Node addons:
// - DPAPI via PowerShell System.Security.Cryptography.ProtectedData (stdin only)
// - Windows Hello via the existing WinRT UserConsentVerifier script
// - Lock-screen watcher via user32 OpenInputDesktop in a single PowerShell child
import { spawn } from "node:child_process";
import readline from "node:readline";

const IS_WIN = process.platform === "win32";

function encodePs(script: string): string {
  return Buffer.from(script, "utf16le").toString("base64");
}

function runPs(
  script: string,
  opts: { input?: string; timeoutMs?: number; env?: NodeJS.ProcessEnv; signal?: AbortSignal } = {},
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    if (!IS_WIN) {
      resolve({ code: 1, stdout: "", stderr: "Windows only" });
      return;
    }
    if (opts.signal?.aborted) {
      resolve({ code: 130, stdout: "", stderr: "已取消" });
      return;
    }
    const env = { ...process.env, ...(opts.env || {}) };
    const child = spawn(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePs(script)],
      { windowsHide: true, stdio: ["pipe", "pipe", "pipe"], env },
    );
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let done = false;
    let abortFallback: NodeJS.Timeout | undefined;
    const onAbort = () => {
      if (done) return;
      try {
        child.kill();
      } catch {
        /* ignore */
      }
      // PowerShell may not emit close promptly if a dialog is blocking; bound
      // the wait so a cancelled caller settles.
      abortFallback = setTimeout(() => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve({ code: 130, stdout: Buffer.concat(out).toString("utf8"), stderr: "已取消" });
      }, 1000);
      abortFallback.unref?.();
    };
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      clearTimeout(abortFallback);
      opts.signal?.removeEventListener("abort", onAbort);
      try {
        child.kill();
      } catch {
        /* ignore */
      }
      resolve({ code: 124, stdout: Buffer.concat(out).toString("utf8"), stderr: "PowerShell 超时" });
    }, opts.timeoutMs ?? 30_000);
    child.stdout.on("data", (d: Buffer) => out.push(d));
    child.stderr.on("data", (d: Buffer) => err.push(d));
    child.stdin.on("error", () => {
      /* PowerShell may exit before stdin is fully consumed; close code/stderr is authoritative */
    });
    child.on("error", (e) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      clearTimeout(abortFallback);
      opts.signal?.removeEventListener("abort", onAbort);
      resolve({ code: 1, stdout: "", stderr: String(e?.message || e) });
    });
    child.on("close", (code) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      clearTimeout(abortFallback);
      opts.signal?.removeEventListener("abort", onAbort);
      resolve({ code: code ?? 1, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8") });
    });
    if (opts.input !== undefined) child.stdin.end(opts.input, "utf8");
    else child.stdin.end();
  });
}

const DPAPI_PS = [
  "$ErrorActionPreference = 'Stop'",
  "Add-Type -AssemblyName System.Security",
  "$raw = [Console]::In.ReadToEnd()",
  "$req = $raw | ConvertFrom-Json",
  "$data = [Convert]::FromBase64String([string]$req.data)",
  "$entropy = [Convert]::FromBase64String([string]$req.entropy)",
  "$scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser",
  "if ([string]$req.op -eq 'protect') {",
  "  $out = [System.Security.Cryptography.ProtectedData]::Protect($data, $entropy, $scope)",
  "} else {",
  "  $out = [System.Security.Cryptography.ProtectedData]::Unprotect($data, $entropy, $scope)",
  "}",
  "[Console]::Out.Write([Convert]::ToBase64String($out))",
].join("\n");

export function dpapiAvailable(): boolean {
  return IS_WIN;
}

export async function dpapiProtect(text: string, entropy: Buffer): Promise<Buffer> {
  if (!IS_WIN) throw new Error("DPAPI 仅 Windows 可用");
  const input = JSON.stringify({
    op: "protect",
    data: Buffer.from(text, "utf8").toString("base64"),
    entropy: entropy.toString("base64"),
  });
  const r = await runPs(DPAPI_PS, { input, timeoutMs: 30_000 });
  if (r.code !== 0) throw new Error((r.stderr || r.stdout || "DPAPI protect failed").trim());
  return Buffer.from(r.stdout.trim(), "base64");
}

export async function dpapiUnprotect(blob: Buffer, entropy: Buffer): Promise<string> {
  if (!IS_WIN) throw new Error("DPAPI 仅 Windows 可用");
  const input = JSON.stringify({
    op: "unprotect",
    data: blob.toString("base64"),
    entropy: entropy.toString("base64"),
  });
  const r = await runPs(DPAPI_PS, { input, timeoutMs: 30_000 });
  if (r.code !== 0) throw new Error((r.stderr || r.stdout || "DPAPI unprotect failed").trim());
  const out = Buffer.from(r.stdout.trim(), "base64").toString("utf8");
  if (!out) throw new Error("DPAPI 解密结果为空");
  return out;
}

const HELLO_PS = [
  "$ErrorActionPreference = 'Stop'",
  "try {",
  "  Add-Type -AssemblyName System.Runtime.WindowsRuntime",
  "  $null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime]",
  "} catch {",
  "  Write-Output 'Unavailable'",
  "  exit 0",
  "}",
  "$asTask = ([WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {",
  "  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'",
  "})[0]",
  "function Await($op, $type) {",
  "  try {",
  "    $task = $asTask.MakeGenericMethod($type).Invoke($null, @($op))",
  "    if (-not $task.Wait(20000)) { return $null }",
  "    return $task.Result",
  "  } catch { return $null }",
  "}",
  "$avail = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])",
  "$mode = $env:KP_HELLO_MODE",
  "if ($mode -eq 'check') {",
  "  if ($null -eq $avail) { Write-Output 'Unavailable' } else { Write-Output \"$avail\" }",
  "  exit 0",
  "}",
  "if (\"$avail\" -ne 'Available') {",
  "  Write-Output 'Unavailable'",
  "  exit 0",
  "}",
  "$reason = if ($env:KP_HELLO_REASON) { $env:KP_HELLO_REASON } else { 'Unlock kp-broker vault' }",
  "$result = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($reason)) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])",
  "if ($null -eq $result) { Write-Output 'Unavailable' } else { Write-Output \"$result\" }",
].join("\n");

export async function helloAvailable(): Promise<boolean> {
  if (!IS_WIN) return false;
  const r = await runPs(HELLO_PS, { timeoutMs: 15_000, env: { KP_HELLO_MODE: "check", KP_HELLO_REASON: "" } });
  return r.stdout.trim() === "Available";
}

export async function helloVerify(reason: string): Promise<boolean> {
  if (!IS_WIN) return false;
  const r = await runPs(HELLO_PS, {
    timeoutMs: 60_000,
    env: { KP_HELLO_MODE: "verify", KP_HELLO_REASON: reason || "Unlock kp-broker vault" },
  });
  return r.stdout.trim() === "Verified";
}

const APPROVE_PS = [
  "$ErrorActionPreference = 'Stop'",
  "Add-Type -AssemblyName System.Windows.Forms",
  "Add-Type -AssemblyName System.Drawing",
  "[System.Windows.Forms.Application]::EnableVisualStyles()",
  "$form = New-Object System.Windows.Forms.Form",
  "$form.Text = 'Credential bridge · 审批'",
  "$form.TopMost = $true",
  "$form.StartPosition = 'CenterScreen'",
  "$form.Width = 580",
  "$form.Height = 280",
  "$form.FormBorderStyle = 'FixedDialog'",
  "$form.MaximizeBox = $false",
  "$form.MinimizeBox = $false",
  "$form.Tag = 'deny'",
  "$msg = New-Object System.Windows.Forms.Label",
  "$msg.Dock = 'Fill'",
  "$msg.Padding = '20,16,20,10'",
  "$msg.Text = \"AI 想用凭据条目「$env:KP_APPROVE_ENTRY」执行 $env:KP_APPROVE_ACTION，访问主机 $env:KP_APPROVE_HOST。`r`n`r`n说明（未核验）：$env:KP_APPROVE_DETAIL\"",
  "$form.Controls.Add($msg)",
  "$bar = New-Object System.Windows.Forms.Panel",
  "$bar.Dock = 'Bottom'",
  "$bar.Height = 52",
  "$form.Controls.Add($bar)",
  "$b1 = New-Object System.Windows.Forms.Button",
  "$b1.Text = '允许这一次'",
  "$b1.Left = 20; $b1.Top = 12; $b1.Width = 160",
  "$b1.Add_Click({ $form.Tag = 'once'; $form.Close() })",
  "$bar.Controls.Add($b1)",
  "$b2 = New-Object System.Windows.Forms.Button",
  "$b2.Text = '锁定前一直允许'",
  "$b2.Left = 188; $b2.Top = 12; $b2.Width = 160",
  "$b2.Add_Click({ $form.Tag = 'until_lock'; $form.Close() })",
  "$bar.Controls.Add($b2)",
  "$b3 = New-Object System.Windows.Forms.Button",
  "$b3.Text = '拒绝'",
  "$b3.Left = 356; $b3.Top = 12; $b3.Width = 160",
  "$b3.Add_Click({ $form.Tag = 'deny'; $form.Close() })",
  "$bar.Controls.Add($b3)",
  "$form.Add_Shown({ $form.Activate() })",
  "$timer = New-Object System.Windows.Forms.Timer",
  "$timer.Interval = [Math]::Max(1000, [int]$env:KP_APPROVE_TIMEOUT * 1000)",
  "$timer.Add_Tick({ $timer.Stop(); $form.Tag = 'deny'; $form.Close() })",
  "$timer.Start()",
  "$null = $form.ShowDialog()",
  "$timer.Stop()",
  "[Console]::Out.Write([string]$form.Tag)",
].join("\n");

/** Desktop fallback for approval_mode="tk": a small topmost three-button dialog. */
export async function desktopApprover(args: {
  entry: string;
  action: string;
  host: string;
  detail: string;
  timeout: number;
  signal?: AbortSignal;
}): Promise<string> {
  if (!IS_WIN) return "deny";
  if (args.signal?.aborted) return "deny";
  const r = await runPs(APPROVE_PS, {
    timeoutMs: (Math.max(5, args.timeout) + 15) * 1000,
    signal: args.signal,
    env: {
      KP_APPROVE_ENTRY: args.entry,
      KP_APPROVE_ACTION: args.action,
      KP_APPROVE_HOST: args.host || "",
      KP_APPROVE_DETAIL: String(args.detail || "").slice(0, 400),
      KP_APPROVE_TIMEOUT: String(Math.max(1, args.timeout)),
    },
  });
  const choice = r.stdout.trim().toLowerCase();
  return ["once", "until_lock", "deny"].includes(choice) ? choice : "deny";
}

const LOCK_WATCH_PS = [
  "$ErrorActionPreference = 'Stop'",
  "Add-Type -TypeDefinition @'",
  "using System;",
  "using System.Runtime.InteropServices;",
  "using System.Text;",
  "public static class KpDesktop {",
  "  [DllImport(\"user32.dll\", SetLastError=true)] public static extern IntPtr OpenInputDesktop(uint f, bool inherit, uint access);",
  "  [DllImport(\"user32.dll\", SetLastError=true)] public static extern bool CloseDesktop(IntPtr h);",
  "  [DllImport(\"user32.dll\", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool GetUserObjectInformationW(IntPtr h, int idx, StringBuilder buf, uint len, out uint needed);",
  "  public static string State() {",
  "    IntPtr h = OpenInputDesktop(0, false, 0x0001);",
  "    if (h == IntPtr.Zero) return \"locked\";",
  "    try {",
  "      var sb = new StringBuilder(256);",
  "      uint needed;",
  "      if (!GetUserObjectInformationW(h, 2, sb, 512, out needed)) return \"unknown\";",
  "      return sb.ToString().Trim().ToLowerInvariant() == \"default\" ? \"unlocked\" : \"locked\";",
  "    } finally { CloseDesktop(h); }",
  "  }",
  "}",
  "'@",
  "$last = ''",
  "while ($true) {",
  "  try { $s = [KpDesktop]::State() } catch { $s = 'unknown' }",
  "  if (($s -eq 'locked' -or $s -eq 'unlocked') -and $s -ne $last) {",
  "    Write-Output $s",
  "    [Console]::Out.Flush()",
  "    $last = $s",
  "  }",
  "  Start-Sleep -Milliseconds 1500",
  "}",
].join("\n");

export interface DesktopLockWatcher {
  stop(): void;
}

/** Start one persistent PowerShell watcher; emits when the input desktop is not Default. */
export function startDesktopLockWatcher(onLocked: () => void): DesktopLockWatcher | null {
  if (!IS_WIN) return null;
  let child: any;
  try {
    child = spawn(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePs(LOCK_WATCH_PS)],
      { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
    );
  } catch {
    return null;
  }
  child.on("error", () => {
    /* watcher is best-effort */
  });
  const rl = readline.createInterface({ input: child.stdout });
  rl.on("line", (line) => {
    if (line.trim() === "locked") {
      try {
        onLocked();
      } catch {
        /* ignore callback errors */
      }
    }
  });
  let stopped = false;
  return {
    stop() {
      if (stopped) return;
      stopped = true;
      try {
        rl.close();
      } catch {
        /* ignore */
      }
      try {
        child.kill();
      } catch {
        /* ignore */
      }
    },
  };
}
