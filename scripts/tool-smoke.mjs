// Smoke-test the Host tool bodies against the LOCAL broker without loading DSH:
//   node scripts/tool-smoke.mjs
// It bundles src/tools.ts with a stub defineTool and calls a few read-only tools.
import { build } from "esbuild";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmp = await mkdtemp(path.join(os.tmpdir(), "kpb-tool-smoke-"));
const outfile = path.join(tmp, "bundle.mjs");

const entry = [
  `import { BrokerClient } from ${JSON.stringify(path.join(root, "src/broker-client.ts"))};`,
  `import { registerTools } from ${JSON.stringify(path.join(root, "src/tools.ts"))};`,
  "const tools = new Map();",
  "const ctx = { tools: { register(t) { tools.set(t.name, t); return () => {}; } }, effect(fn) { return fn(); } };",
  `registerTools(ctx, new BrokerClient({ brokerDir: ${JSON.stringify(path.join(root, "broker"))} }));`,
  "const out = { registered: [...tools.keys()] };",
  "const call = async (name, args) => { try { out[name] = await tools.get(name).execute(args, {}); } catch (e) { out[name] = 'THREW: ' + String(e); } };",
  "await call('cred_status', {});",
  "await call('cred_list', { query: 'no-such-entry-kpb-smoke', limit: 3 });",
  "await call('cred_totp', { entry: 'no-such-entry-kpb-smoke' });",
  "await call('cred_audit', { action: 'verify' });",
  "console.log(JSON.stringify(out, null, 2));",
].join("\n");

await build({
  stdin: { contents: entry, resolveDir: root, loader: "ts", sourcefile: "tool-smoke-entry.ts" },
  outfile,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  alias: { "@deepseek-ai/dsh-tools": path.join(root, "scripts/stub-dsh-tools.mjs") },
  logLevel: "error",
});

try {
  await import(pathToFileURL(outfile).href + "?t=" + Date.now());
} finally {
  await rm(tmp, { recursive: true, force: true });
}
