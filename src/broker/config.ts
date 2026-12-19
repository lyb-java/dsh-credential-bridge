import fs from "node:fs";
import path from "node:path";
import { expandVars } from "../shared/state";

export function whichCommand(prog: string): string | null {
  if (!prog) return null;
  if (path.isAbsolute(prog) && fs.existsSync(prog)) return prog;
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
        /* keep looking */
      }
    }
  }
  return null;
}

/**
 * Load config.json, resolve relative paths against paths_root (or the config
 * directory), and fill product defaults. Relative paths still supported for
 * portable test fixtures; ~ and env vars expand the same way as before.
 */
export function loadConfig(configPath: string): Record<string, any> {
  const abs = path.resolve(configPath);
  const rawText = fs.readFileSync(abs, "utf8");
  const cfg = JSON.parse(rawText);
  const base = path.dirname(abs);
  let root = base;
  const pathsRoot = cfg.paths_root;
  if (typeof pathsRoot === "string" && pathsRoot.trim()) {
    const expanded = expandVars(pathsRoot.trim());
    root = path.resolve(base, expanded);
  } else if (process.env.KP_WORKSPACE_ROOT) {
    root = path.resolve(expandVars(process.env.KP_WORKSPACE_ROOT));
  }
  for (const key of ["database", "index_file", "keepassxc_cli"]) {
    const v = cfg[key];
    if (typeof v === "string" && v) {
      const expanded = expandVars(v);
      const absolute = path.isAbsolute(expanded) || /^[A-Za-z]:[\\/]/.test(expanded);
      cfg[key] = absolute ? expanded : path.resolve(root, expanded);
    }
  }
  const cli = cfg.keepassxc_cli;
  if (typeof cli === "string" && cli) {
    let exists = false;
    try {
      exists = fs.statSync(cli).isFile();
    } catch {
      exists = false;
    }
    if (!exists) {
      const found = whichCommand(cli);
      if (found) cfg.keepassxc_cli = found;
    }
  }
  cfg.host ??= "127.0.0.1";
  cfg.port ??= 18765;
  cfg.exec = {
    allowed_commands: ["curl", "ssh", "mysql", "psql", "sqlcmd"],
    denied_flags: [],
    denied_substrings: [],
    timeout_sec: 60,
    ...(cfg.exec || {}),
  };
  cfg.ssh = {
    ssh_add: "C:/Windows/System32/OpenSSH/ssh-add.exe",
    ssh: "C:/Windows/System32/OpenSSH/ssh.exe",
    lifetime_sec: 0,
    ...(cfg.ssh || {}),
  };
  cfg.command_overrides ??= {};
  cfg.write = { enabled: true, ...(cfg.write || {}) };
  cfg.security = {
    idle_lock_minutes: 30,
    auto_unlock: true,
    require_hello: false,
    lock_on_lock_screen: false,
    lock_on_resume: false,
    unlock_max_attempts: 5,
    unlock_lockout_sec: 60,
    ...(cfg.security || {}),
  };
  cfg.policy = {
    host_enforcement: "off",
    approve_unknown_hosts: false,
    approval_mode: "tk",
    approval_timeout_sec: 45,
    entry_hosts: {},
    default_allow_hosts: [],
    ...(cfg.policy || {}),
  };
  cfg.http = { timeout_sec: 60, max_response_bytes: 2_000_000, ...(cfg.http || {}) };
  cfg._config_path = abs;
  return cfg;
}
