import fs from "node:fs";
import path from "node:path";
import { configPathValue, defaultBrokerConfig, isPathLike } from "../shared/state";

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
  for (const key of ["database", "index_file"]) {
    const resolved = configPathValue(cfg, key, abs);
    if (resolved) cfg[key] = resolved;
  }
  // A bare command name ("keepassxc-cli") is a PATH lookup, not a path
  // relative to the config directory. Only path-like values are resolved.
  if (typeof cfg.keepassxc_cli === "string" && cfg.keepassxc_cli.trim()) {
    const rawCli = cfg.keepassxc_cli.trim();
    if (isPathLike(rawCli)) {
      const resolved = configPathValue(cfg, "keepassxc_cli", abs);
      if (resolved) cfg.keepassxc_cli = resolved;
    } else {
      cfg.keepassxc_cli = rawCli;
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
  // Missing sections inherit the same product defaults as the example
  // template (strict policy, default deny lists) instead of a looser shadow
  // default set. Code-level minimum denials in security.ts remain mandatory.
  const defaults = defaultBrokerConfig();
  cfg.host = typeof cfg.host === "string" && cfg.host.trim() ? cfg.host : defaults.host;
  cfg.port ??= defaults.port;
  const mergeSection = (key: string): Record<string, any> => {
    const supplied = cfg[key];
    const extra = supplied && typeof supplied === "object" && !Array.isArray(supplied) ? supplied : {};
    return { ...structuredClone(defaults[key]), ...extra };
  };
  cfg.exec = mergeSection("exec");
  cfg.ssh = mergeSection("ssh");
  cfg.command_overrides ??= {};
  cfg.write = mergeSection("write");
  cfg.security = mergeSection("security");
  cfg.policy = mergeSection("policy");
  cfg.http = mergeSection("http");
  cfg._config_path = abs;
  return cfg;
}
