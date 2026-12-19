import type { IncomingMessage, ServerResponse } from "node:http";
import type { BrokerCall, BrokerClient } from "./broker-client";

const PREFIX = "/api/dsh-kp-bridge";

export type Guard = (req: IncomingMessage, res: ServerResponse) => boolean;

function writeJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
  });
  res.end(payload);
}

/** Read a small JSON body (max 64 KiB). Returns undefined on malformed JSON. */
function readJsonBody(req: IncomingMessage): Promise<any | undefined> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let aborted = false;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > 64 * 1024) {
        aborted = true;
        resolve(undefined);
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (aborted) return;
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(text);
        resolve(parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : undefined);
      } catch {
        resolve(undefined);
      }
    });
    req.on("error", () => resolve(undefined));
  });
}

/**
 * Same decision DSH's own request admission makes. The connection service
 * (with its authentication provider) is required; missing it fails closed.
 */
export function bridgeAuthRejection(request: any, connection: any): number | undefined {
  if (connection === undefined || connection === null) return 503;
  const admit = connection.admit;
  if (typeof admit !== "function") return 503;
  try {
    const admission = admit.call(connection, request);
    if (admission && typeof admission === "object") {
      if ("rejection" in admission) return admission.rejection as number | undefined;
      if ("peer" in admission) return undefined;
    }
    return 503;
  } catch {
    return 503;
  }
}

/** CSRF hardening on top of admission: POST only, same-origin only. */
export function sameOriginRequest(req: IncomingMessage): boolean {
  const host = req.headers.host;
  if (typeof host !== "string" || !host) return false;
  if (req.headers["sec-fetch-site"] === "cross-site") return false;
  const origin = req.headers.origin;
  if (origin !== undefined) {
    try {
      if (new URL(origin).host !== host) return false;
    } catch {
      return false;
    }
  }
  return true;
}

function failure(r: BrokerCall, fallback: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { ok: false, error: r.error || fallback, status: r.status, ...extra };
}

export function makeRoutes(client: BrokerClient, guard: Guard): any[] {
  const route = (name: string, handler: (body: any, req: IncomingMessage, res: ServerResponse) => Promise<void>) => ({
    kind: "exact",
    path: `${PREFIX}/${name}`,
    handler: async (req: IncomingMessage, res: ServerResponse) => {
      if (!guard(req, res)) return;
      let body: any = {};
      if (req.method === "POST") {
        body = await readJsonBody(req);
        if (body === undefined) {
          writeJson(res, 400, { ok: false, error: "malformed JSON body" });
          return;
        }
      }
      try {
        await handler(body, req, res);
      } catch (e: any) {
        writeJson(res, 200, { ok: false, error: String(e?.message || e) });
      }
    },
  });

  return [
    route("status", async (_body, _req, res) => {
      writeJson(res, 200, await client.status());
    }),

    route("start", async (_body, _req, res) => {
      writeJson(res, 200, await client.startBroker());
    }),

    route("restart", async (_body, _req, res) => {
      writeJson(res, 200, await client.restartBroker());
    }),

    route("unlock", async (body, _req, res) => {
      const password = typeof body.password === "string" ? body.password : "";
      if (!password) {
        writeJson(res, 200, { ok: false, error: "请输入主密码" });
        return;
      }
      const r = await client.call("POST", "/unlock", { password, remember: body.remember === true }, 60_000);
      // Never echo the request body; only the broker's non-secret postcondition.
      if (r.status === 200) {
        writeJson(res, 200, { ok: true, locked: r.json?.locked, remembered: r.json?.remembered });
      } else {
        writeJson(res, 200, failure(r, "解锁失败"));
      }
    }),

    route("lock", async (_body, _req, res) => {
      const r = await client.call("POST", "/lock", {}, 10_000);
      writeJson(res, 200, r.status === 200 ? { ok: true, ...r.json } : failure(r, "锁定失败"));
    }),

    route("forget", async (_body, _req, res) => {
      const r = await client.call("POST", "/forget", {}, 10_000);
      writeJson(res, 200, r.status === 200 ? { ok: true, ...r.json } : failure(r, "清除失败"));
    }),

    route("entries", async (body, _req, res) => {
      const q = typeof body.query === "string" ? body.query.slice(0, 200) : "";
      const limit = Math.max(1, Math.min(1000, Math.floor(Number(body.limit) || 500)));
      const r = await client.entries(q, limit);
      if (r.status !== 200) {
        writeJson(res, 200, failure(r, "读取条目失败", { items: [] }));
        return;
      }
      const items = Array.isArray(r.json?.items) ? r.json.items : [];
      writeJson(res, 200, {
        ok: true,
        count: r.json?.count ?? items.length,
        items,
        truncated: r.json?.truncated === true,
      });
    }),

    route("totp", async (body, _req, res) => {
      const entry = typeof body.entry === "string" ? body.entry.trim() : "";
      if (!entry) {
        writeJson(res, 200, { ok: false, error: "entry 必填" });
        return;
      }
      const r = await client.call("GET", "/totp?entry=" + encodeURIComponent(entry), undefined, 30_000);
      if (r.status !== 200) {
        writeJson(res, 200, failure(r, "读取 TOTP 失败"));
        return;
      }
      writeJson(res, 200, {
        ok: true,
        code: r.json?.code,
        remaining: r.json?.remaining,
        period: r.json?.period ?? 30,
        entry: r.json?.entry ?? entry,
      });
    }),

    route("policy-get", async (_body, _req, res) => {
      const r = await client.call("GET", "/policy", undefined, 8_000);
      if (r.status !== 200) {
        writeJson(res, 200, failure(r, "读取策略失败"));
        return;
      }
      writeJson(res, 200, { ok: true, ...r.json });
    }),

    route("policy-save", async (body, _req, res) => {
      const patch = body.patch && typeof body.patch === "object" && !Array.isArray(body.patch) ? body.patch : null;
      if (!patch) {
        writeJson(res, 200, { ok: false, error: "缺少 patch 对象" });
        return;
      }
      const r = await client.savePolicy(patch);
      if (r.status !== 200) {
        writeJson(res, 200, failure(r, "保存策略失败"));
        return;
      }
      writeJson(res, 200, { ok: true, ...r.json });
    }),

    route("database-set", async (body, _req, res) => {
      const database = typeof body.database === "string" ? body.database.trim() : "";
      if (!database || database.length > 4096) {
        writeJson(res, 200, { ok: false, error: "请填写凭证库文件路径" });
        return;
      }
      const r = await client.setDatabase(database);
      writeJson(res, 200, r.ok ? { ok: true, ...r } : { ok: false, error: r.error || "切换凭证库失败" });
    }),

    route("approvals", async (_body, _req, res) => {
      const r = await client.approvals();
      if (r.status === 200) {
        writeJson(res, 200, {
          ok: true,
          items: r.json?.items ?? [],
          history: Array.isArray(r.json?.history) ? r.json.history : [],
          grants: Array.isArray(r.json?.grants) ? r.json.grants : [],
        });
      } else {
        writeJson(res, 200, failure(r, "读取审批队列失败", { items: [], history: [], grants: [] }));
      }
    }),

    route("approval-decide", async (body, _req, res) => {
      const id = typeof body.id === "string" ? body.id : "";
      const choice = typeof body.choice === "string" ? body.choice : "";
      if (!id || !["once", "until_lock", "deny"].includes(choice)) {
        writeJson(res, 200, { ok: false, error: "参数非法" });
        return;
      }
      const r = await client.call("POST", "/approvals/decide", { id, choice }, 10_000);
      writeJson(res, 200, r.status === 200 ? { ok: true } : failure(r, "审批失败"));
    }),

    route("grants-revoke", async (body, _req, res) => {
      const entry = typeof body.entry === "string" ? body.entry.trim() : "";
      const host = typeof body.host === "string" ? body.host.trim() : "";
      const action = typeof body.action === "string" ? body.action.trim() : "";
      if (!entry || !host) {
        writeJson(res, 200, { ok: false, error: "缺少 entry 或 host" });
        return;
      }
      const r = await client.revokeGrant(entry, host, action || undefined);
      writeJson(res, 200, r.status === 200 ? { ok: true, ...r.json } : failure(r, "撤销授权失败"));
    }),

    route("audit", async (body, _req, res) => {
      const n = Math.max(1, Math.min(500, Math.floor(Number(body.tail) || 30)));
      const action = typeof body.action === "string" ? body.action.trim() : "";
      const entry = typeof body.entry === "string" ? body.entry.trim() : "";
      const qs = new URLSearchParams({ tail: String(n) });
      if (action) qs.set("action", action);
      if (entry) qs.set("entry", entry);
      const r = await client.call("GET", `/audit?${qs.toString()}`, undefined, 15_000);
      if (r.status === 200) {
        writeJson(res, 200, { ok: true, count: r.json?.count ?? 0, items: r.json?.items ?? [] });
      } else {
        writeJson(res, 200, failure(r, "读取审计失败", { items: [] }));
      }
    }),

    route("audit-verify", async (_body, _req, res) => {
      const r = await client.call("POST", "/audit/verify", {}, 30_000);
      if (r.status === 200) writeJson(res, 200, { ok: true, result: r.json });
      else writeJson(res, 200, failure(r, "校验失败"));
    }),

    route("diagnostics", async (_body, _req, res) => {
      writeJson(res, 200, await client.diagnostics());
    }),
  ];
}
