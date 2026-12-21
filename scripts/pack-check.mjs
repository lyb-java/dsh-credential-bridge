#!/usr/bin/env node
// Verifies the npm/pnpm tarball contents, not just the worktree: a locally
// present broker/config.json, config.json.bak, __pycache__ or vault artifact
// must never be packed even though they exist on disk.
//
// Besides a forbidden-name deny list, every packed path must match an explicit
// allow-list. `files: ["src/", "lib/"]` includes whole directories, and root
// .npmignore does not filter inside those whitelisted directories; the
// allow-list is what stops `src/leak.kdb`, `src/id_rsa` or `src/config.json`
// from slipping into a release.
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const forbidden = [
  /(^|\/)config\.json(\.(bak|tmp|old|restore).*)?$/i,
  /(^|\/)(token|master\.dpapi|broker\.log|audit\.log(\..*)?)$/i,
  /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/i,
  /(^|\/)\.env(\.|$)/i,
  /(^|\/)__pycache__\//i,
  /\.(pyc|py)$/i,
  /\.(kdbx|kdbx-wal|kdbx-old|kdb|key|keyx|pem|ppk|p12|pfx|jks|keystore|psafe3)$/i,
  /\.(log|pid)$/i,
];

const allowed = [
  /^package\.json$/,
  /^lib\/[A-Za-z0-9._-]+\.js$/,
  /^src\/(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+\.(ts|tsx)$/,
  /^scripts\/(?:build|pack-check|secret-scan|stub-dsh-tools|tool-smoke)\.mjs$/,
  /^tests\/[A-Za-z0-9._-]+\.test\.mjs$/,
  /^broker\/config\.example\.json$/,
  /^docs\/DETAIL(?:\.zh)?\.md$/,
  /^docs\/preview\.svg$/,
  /^docs\/screenshots\/[A-Za-z0-9._-]+\.png$/,
  /^locale\/[a-z-]+\.json$/,
  /^assets\/icon-180\.png$/,
  /^screenshots\.json$/,
  /^cordis\.patch\.yml$/,
  /^icon\.svg$/,
  /^(?:README(?:\.zh-CN)?\.md|CHANGELOG\.md|CONTRIBUTING\.md|SECURITY\.md|THREAT_MODEL(?:\.zh-CN)?\.md|LICENSE|tsconfig\.json)$/,
];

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
  "scripts/build.mjs",
  "scripts/pack-check.mjs",
  "scripts/secret-scan.mjs",
  "scripts/stub-dsh-tools.mjs",
  "scripts/tool-smoke.mjs",
  "tests/host-routes.test.mjs",
  "tests/config-schema.test.mjs",
  "tests/runtime.test.mjs",
  "tests/broker.test.mjs",
  "tests/broker-unit.test.mjs",
  "tests/tool-contract.test.mjs",
];

/** Pure validation shared with tests: returns the files that break the gate. */
export function validatePackFiles(input) {
  const files = input.map((f) => String(f).replace(/\\/g, "/"));
  const violations = files.filter((f) => forbidden.some((re) => re.test(f)));
  const unexpected = files.filter((f) => !allowed.some((re) => re.test(f)));
  const missing = required.filter((f) => !files.includes(f));
  return { files, violations, unexpected, missing };
}

function run() {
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
  const report = validatePackFiles((parsed[0]?.files || []).map((f) => f.path));
  if (report.violations.length || report.unexpected.length || report.missing.length) {
    console.error("pack-check: FAILED");
    for (const v of report.violations) console.error("  forbidden packed file: " + v);
    for (const u of report.unexpected) console.error("  unexpected packed file (not in allow-list): " + u);
    for (const m of report.missing) console.error("  missing required file: " + m);
    process.exit(1);
  }
  console.log(
    `pack-check: OK (${report.files.length} files; allow-listed; no config.json/token/vault/key/runtime-cache artifacts)`,
  );
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) run();
