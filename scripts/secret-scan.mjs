#!/usr/bin/env node
// Repository secret guard for dsh-credential-bridge.
// Scans tracked + untracked-but-not-ignored files (git ls-files) so a locally
// present, .gitignore'd broker/config.json is allowed to stay on disk while an
// accidentally staged vault/key/config is still caught. Never prints secret values.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function listFiles() {
  try {
    const out = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
      cwd: root,
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
    });
    return out.split("\0").filter(Boolean);
  } catch {
    // Not a git checkout (e.g. an exported tarball): walk it safely.
    const out = [];
    const skip = new Set([".git", "node_modules", "coverage", ".tmp", "tmp"]);
    const walk = (dir) => {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        if (skip.has(ent.name)) continue;
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) walk(full);
        else if (ent.isFile()) out.push(path.relative(root, full).replace(/\\/g, "/"));
      }
    };
    walk(root);
    return out;
  }
}

const forbiddenNames = [
  /(^|\/)config\.json$/i,
  /(^|\/)config\.json\.(bak|tmp|old)/i,
  /(^|\/)(token|master\.dpapi|broker\.log|audit\.log(\..*)?)$/i,
  /(^|\/)\.env(\.|$)/i,
  /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/i,
  /\.(kdbx|kdbx-wal|kdbx-old|kdb|key|keyx|pem|ppk|p12|pfx|jks|keystore|psafe3)$/i,
  /\.(log|pid)$/i,
  /(^|\/)\.credentials(\.|$)/i,
];
const forbiddenContent = [
  { name: "private-key-block", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { name: "github-token", re: /\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { name: "openai-key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/ },
  { name: "aws-access-key", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: "slack-token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "personal-workspace-path", re: /(E:[\\/]work[\\/]|D:[\\/]devSoft[\\/](?!ideaProject[\\/]dsh-credential-bridge)|个人管理|30-保险箱)/i },
  { name: "personal-user-profile", re: /C:[\\/]Users[\\/]hlgy\b/i },
];
const textExt = new Set([
  ".ts", ".tsx", ".js", ".mjs", ".cjs", ".json", ".md", ".yml", ".yaml", ".py", ".ps1", ".svg", ".txt", ".sh", ".toml", ".ini", ".gitignore",
]);
const violations = [];
const files = listFiles();
for (const rel of files) {
  // The guard itself contains the patterns below; do not self-flag its source.
  if (rel === "scripts/secret-scan.mjs") continue;
  for (const re of forbiddenNames) {
    if (re.test(rel)) violations.push(`${rel}: forbidden file name matches ${re}`);
  }
  const full = path.join(root, rel);
  let st;
  try {
    st = fs.lstatSync(full);
  } catch {
    continue;
  }
  if (!st.isFile() || st.size > 8 * 1024 * 1024) continue;
  const ext = path.extname(rel).toLowerCase();
  if (ext && !textExt.has(ext) && !/^\.env/.test(path.basename(rel)) && path.basename(rel) !== "LICENSE" && path.basename(rel) !== "Dockerfile") continue;
  let text;
  try {
    text = fs.readFileSync(full, "utf8");
  } catch {
    continue;
  }
  for (const rule of forbiddenContent) {
    const m = rule.re.exec(text);
    if (m) {
      // Redact the matched text; only the rule name and location are reported.
      const before = text.slice(0, m.index);
      const line = before.split(/\r?\n/).length;
      violations.push(`${rel}:${line}: content matches ${rule.name} (${m[0].length} chars redacted)`);
    }
  }
}

if (violations.length) {
  console.error("secret-scan: FAILED");
  for (const v of violations) console.error("  - " + v);
  console.error(`scanned ${files.length} files; fix the violations above before committing/pushing.`);
  process.exit(1);
}
console.log(`secret-scan: OK (${files.length} files checked, no credential artifacts or personal paths found)`);
