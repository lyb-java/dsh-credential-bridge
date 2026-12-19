#!/usr/bin/env node
// Verifies the npm/pnpm tarball contents, not just the worktree: a locally
// present broker/config.json, config.json.bak, __pycache__ or vault artifacts
// must never be packed even though they exist on disk.
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const options = {
  cwd: root,
  encoding: "utf8",
  maxBuffer: 32 * 1024 * 1024,
  stdio: ["ignore", "pipe", "ignore"],
};
// npm is a .cmd shim on Windows; a shell is required to spawn it. The command
// string above is constant, so no caller-controlled input is interpolated.
// On POSIX, pass argv directly (a single command string would be an ENOENT).
const raw =
  process.platform === "win32"
    ? execFileSync("npm pack --dry-run --json --silent", { ...options, shell: true })
    : execFileSync("npm", ["pack", "--dry-run", "--json", "--silent"], options);
const parsed = JSON.parse(raw);
const files = (parsed[0]?.files || []).map((f) => String(f.path).replace(/\\/g, "/"));
const forbidden = [
  /(^|\/)broker\/config\.json$/i,
  /(^|\/)broker\/config\.json\.(bak|tmp|old)/i,
  /(^|\/)(token|master\.dpapi|broker\.log|audit\.log(\..*)?)$/i,
  /(^|\/)\.env(\.|$)/i,
  /(^|\/)__pycache__\//i,
  /\.pyc$/i,
  /\.py$/i,
  /\.(kdbx|key|keyx|pem|ppk|p12|pfx|jks|keystore|psafe3)$/i,
];
const violations = files.filter((f) => forbidden.some((re) => re.test(f)));
const required = [
  "lib/index.js",
  "lib/client.js",
  "lib/broker.js",
  "lib/kp.js",
  "broker/config.example.json",
  "docs/DETAIL.md",
  "docs/DETAIL.zh.md",
  "docs/preview.svg",
  "screenshots.json",
  "assets/icon-180.png",
  "docs/screenshots/overview-light.png",
  "docs/screenshots/credentials-light.png",
  "docs/screenshots/approval-card.png",
  "tests/host-routes.test.mjs",
  "tests/runtime.test.mjs",
  "tests/broker.test.mjs",
];
const missing = required.filter((f) => !files.includes(f));
if (violations.length || missing.length) {
  console.error("pack-check: FAILED");
  for (const v of violations) console.error("  forbidden packed file: " + v);
  for (const m of missing) console.error("  missing required file: " + m);
  process.exit(1);
}
console.log(`pack-check: OK (${files.length} files; no config.json/token/vault/key/runtime-cache artifacts)`);
