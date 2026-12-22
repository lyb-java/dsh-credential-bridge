import Schema from "@deepseek-ai/schemastery";
import { BrokerClient, retireLegacyAutostart, type BridgePluginConfig } from "./broker-client";
import { makeRoutes, bridgeAuthRejection, sameOriginRequest } from "./routes";
import { registerTools } from "./tools";

export { BrokerClient, resolvePaths, retireLegacyAutostart } from "./broker-client";
export { resolveConfig } from "./shared/state";

/** Required services for the capabilities this plugin always provides. */
export const inject = ["tools"];

/**
 * Row configuration for this bundle. Every field is optional and marked
 * volatile so the DSH Plugins page can edit it in place; BrokerClient reads
 * the live values through the getter view built by livePluginConfig().
 */
export const Config = Schema.object({
  brokerDir: Schema.string()
    .description("Deprecated (pre-0.4): directory that may hold a legacy broker/config.json; read once during migration, then ignored.")
    .volatile(),
  brokerConfig: Schema.string()
    .description("Advanced: explicit broker config.json path (default: <stateDir>/config.json).")
    .volatile(),
  stateDir: Schema.string()
    .description("Directory for config.json, the local auth token, DPAPI blob, audit log and broker.log (default: %LOCALAPPDATA%/kp-broker).")
    .volatile(),
  python: Schema.string()
    .description("Deprecated (pre-0.4): Python interpreter setting; the broker is now a native Node engine and no Python is used.")
    .volatile(),
  port: Schema.number()
    .description("Broker port override (default: config.json port, or 18765).")
    .volatile(),
  database: Schema.string()
    .description("Deprecated (pre-0.4): vault path override; migrated once into broker config, after which edit the vault path from the Overview panel.")
    .volatile(),
});

const CONFIG_KEYS = ["brokerDir", "brokerConfig", "stateDir", "python", "port", "database"] as const;

function configValue(value: unknown): unknown {
  const v = value as { get?: () => unknown } | undefined;
  return v && typeof v.get === "function" ? v.get() : value;
}

/**
 * Volatile fields arrive as {get()} wrappers. Hand BrokerClient a property-getter
 * view so edits made in the Plugins page apply on the next broker operation.
 */
function livePluginConfig(config: unknown): BridgePluginConfig {
  const source = (config && typeof config === "object" ? config : {}) as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of CONFIG_KEYS) {
    Object.defineProperty(out, key, {
      enumerable: true,
      get: () => configValue(source[key]),
    });
  }
  return out as BridgePluginConfig;
}

/**
 * Host half of dsh-credential-bridge.
 *
 * - Tools: cred_status / cred_list / cred_http / cred_exec / cred_totp / cred_audit.
 *   They call the bundled native Node broker; no tool can reveal a password.
 * - Web routes under /api/dsh-kp-bridge/* for the DSH panel: status, start, unlock,
 *   lock, forget, audit, audit-verify, approvals, approval-decide. Requests are
 *   admitted by DSH's own connection service and must be same-origin POSTs.
 */
export function apply(ctx: any, config: any = {}): void {
  // The DSH host owns the broker lifetime: it starts the bundled broker with
  // this client and the broker exits when this process (or its IPC pipe) dies.
  const client = new BrokerClient(livePluginConfig(config), { managedByDsh: true });
  registerTools(ctx, client);

  // Optional human-only slash commands. They are never exposed as tools and
  // never accept a master password as command input (command text could be
  // echoed by the UI); unlocking stays in the sidebar panel's password field.
  ctx.inject(["commands"], (cctx: any) => {
    const register = (def: any, label: string) => {
      try {
        cctx.effect(() => cctx.commands.register(def), `kp-bridge: command ${label}`);
      } catch {
        /* older hosts or duplicate command names: optional surface */
      }
    };
    register(
      {
        name: "cred-status",
        description: "Show the local credential bridge status (never returns passwords)",
        handler: async () => {
          const st = await client.status();
          if (!st.online) {
            return { kind: "error" as const, text: `Credential bridge is offline: ${st.error || "unknown"}. Open the 凭证桥 panel to start it.` };
          }
          const h = st.health || {};
          const text = h.locked
            ? "Credential bridge: locked. Open the 凭证桥 panel in the sidebar to unlock."
            : `Credential bridge: unlocked (${h.entries ?? "?"} entries, v${h.version || "?"}).`;
          return { kind: "success" as const, text };
        },
      },
      "cred-status",
    );
    register(
      {
        name: "cred-lock",
        description: "Lock the credential bridge vault now",
        handler: async () => {
          const r = await client.call("POST", "/lock", {}, 10_000);
          if (r.status === 200) return { kind: "success" as const, text: "Credential bridge vault locked. AI credential calls are now refused." };
          return { kind: "error" as const, text: `Could not lock: ${r.error || `HTTP ${r.status}`}` };
        },
      },
      "cred-lock",
    );
    register(
      {
        name: "cred-unlock",
        description: "Unlock the credential bridge vault (opens guidance; the master password is only entered in the 凭证桥 panel)",
        handler: async () => {
          const st = await client.status();
          if (!st.online) {
            return { kind: "error" as const, text: "Credential bridge is offline. Open the 凭证桥 panel in the sidebar and click “Start broker”." };
          }
          if (!st.health?.locked) {
            return { kind: "success" as const, text: "Credential bridge is already unlocked." };
          }
          return { kind: "error" as const, text: "Vault is locked. Open the 凭证桥 panel in the sidebar and enter the master password there — master passwords are never accepted in chat or slash commands." };
        },
      },
      "cred-unlock",
    );
  });

  ctx.inject(["webServer"], (sctx: any) => {
    // DSH >= 0.3 resolves connection.admit() through connection.authentication;
    // the handler must run in a context that injected that service.
    let connectionContext: any = sctx;
    try {
      if (typeof sctx.inject === "function") {
        sctx.inject(["connection.authentication"], (actx: any) => {
          connectionContext = actx;
          actx.effect(() => () => {
            if (connectionContext === actx) connectionContext = sctx;
          }, "kp-bridge: connection auth context");
        });
      }
    } catch {
      /* older hosts: keep sctx */
    }

    const guard = (req: any, res: any): boolean => {
      let connection: any;
      try {
        connection = connectionContext.get("connection");
      } catch {
        connection = undefined;
      }
      const rejection = bridgeAuthRejection(req, connection);
      if (rejection !== undefined) {
        res.writeHead(typeof rejection === "number" ? rejection : 503, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "host authentication required" }));
        return false;
      }
      if (!sameOriginRequest(req)) {
        res.writeHead(403, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "same-origin request required" }));
        return false;
      }
      if (req.method !== "POST") {
        res.writeHead(405, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "method not allowed: " + String(req.method || "") }));
        return false;
      }
      return true;
    };

    const routes = makeRoutes(client, guard);
    for (const route of routes) {
      sctx.effect(() => sctx.get("webServer").register(route), `kp-bridge: ${route.path}`);
    }
  });

  // 0.7.0 lifecycle migration: a standalone login-autostart broker must not
  // linger after DSH exits. Remove the old shortcut, then start the broker as
  // a child of this DSH process (the broker exits when DSH exits/crashes).
  try {
    if (retireLegacyAutostart()) {
      console.log("[dsh-credential-bridge] 已移除旧版 Windows 登录自启快捷方式；broker 现在随 DSH 启停。");
    }
  } catch {
    /* best effort */
  }
  const timer = setTimeout(() => {
    void client
      .startBroker()
      .then((r) => {
        if (!r.ok) console.error("[dsh-credential-bridge] broker 自动启动失败: " + (r.error || "未知错误"));
      })
      .catch((e: any) => {
        console.error("[dsh-credential-bridge] broker 自动启动异常: " + String(e?.message || e));
      });
  }, 0);
  (timer as any).unref?.();
}
