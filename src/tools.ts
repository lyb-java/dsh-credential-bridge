import { defineTool } from "@deepseek-ai/dsh-tools";
import type { BrokerCall, BrokerClient } from "./broker-client";

const TEXT_OUTPUT = {
  schema: { type: "string" },
  render: (_args: unknown, value: unknown) => [{ type: "text", text: String(value ?? "") }],
};

interface ToolExecContext {
  signal?: AbortSignal;
}

function isCancelledError(r: BrokerCall): boolean {
  return r.aborted === true || r.error === "请求已取消";
}

function clip(text: unknown, max: number): string {
  const s = String(text ?? "");
  if (s.length <= max) return s;
  return s.slice(0, max) + `\n…[已截断，共 ${s.length} 字符，显示前 ${max} 字符]`;
}

/** Turn a failed broker call into a short, actionable message for the model. */
export function brokerErrorText(r: BrokerCall, extra = ""): string {
  if (isCancelledError(r)) return "请求已取消（凭证桥操作未完成）。";
  if (r.offline) {
    return "凭证桥 broker 未运行：请让用户在 DSH 侧栏「凭证桥」面板点「启动 broker」。";
  }
  const suffix = extra && (r.status === 403 || r.status === 404) ? ` ${extra}` : "";
  if (r.status === 423) return "凭证库已锁定：请让用户在 DSH 侧栏「凭证桥」面板解锁（或在本机终端运行 kp unlock）。";
  if (r.status === 403) return `被凭证桥策略拒绝：${r.error || "forbidden"}${suffix}`;
  if (r.status === 401) return "主密码错误或凭证库无法解锁。";
  if (r.status === 429) return `解锁尝试过多：${r.error || "请稍后再试"}`;
  if (r.status === 0) return `凭证桥请求失败：${r.error || "未知错误"}`;
  return `凭证桥返回 HTTP ${r.status}：${r.error || "未知错误"}${suffix}`;
}

export function registerTools(ctx: any, client: BrokerClient): void {
  const register = (name: string, tool: any): void => {
    ctx.effect(() => ctx.tools.register(defineTool({ name, output: TEXT_OUTPUT, ...tool })), `kp-bridge: tool ${name}`);
  };

  register("cred_status", {
    description:
      "查看本机凭证桥（kp-broker）状态：是否已锁定、条目数、是否已用 DPAPI 记住主密码，以及主机策略摘要。不会返回任何密码。若 locked=true，让用户在 DSH 侧栏「凭证桥」面板解锁，不要自行读取 KeePass 库。",
    parameters: {},
    async execute(_args: unknown, exec?: ToolExecContext) {
      const signal = exec?.signal;
      const st = await client.status(signal);
      if (signal?.aborted || st.aborted) return "请求已取消（凭证桥状态查询被调用方中止）。";
      if (!st.online) {
        return `凭证桥未运行或不可达：${st.error || "未知原因"}\n用户可在 DSH 侧栏「凭证桥」面板点「启动 broker」。`;
      }
      const h = st.health || {};
      const sessionMode = h.lock_mode === "dsh_session" || st.policy?.lockMode === "dsh_session";
      const idleMinutes = Number(h.idle_lock_minutes ?? st.policy?.idleLockMinutes ?? 0) || 0;
      const lockOnScreen = h.lock_on_lock_screen === true || st.policy?.lockOnLockScreen === true;
      const lockOnResume = h.lock_on_resume === true || st.policy?.lockOnResume === true;
      const autoLockSummary = [
        `空闲=${idleMinutes > 0 ? `${idleMinutes} 分钟` : "关闭"}`,
        `锁屏=${lockOnScreen ? "开" : "关"}`,
        `睡眠唤醒=${lockOnResume ? "开" : "关"}`,
      ].join("；");
      return [
        `凭证桥 kp-broker v${h.version || "?"}`,
        h.locked ? "状态：已锁定（AI 的凭证请求会返回 423，需要用户解锁）" : `状态：运行中，已解锁（${h.entries ?? "?"} 个条目）`,
        sessionMode
          ? "主密码：会话保持模式不保存（DSH 重启后需重新解锁）"
          : `主密码：${h.remembered ? "已用 DPAPI 记住" : "未记住（重启后需解锁一次）"}`,
        sessionMode
          ? "自动锁定：会话保持（空闲/锁屏/睡眠不锁，直到手动锁定、切换凭证库或 DSH 退出/重启）"
          : `自动锁定：${autoLockSummary}${idleMinutes === 0 && (lockOnScreen || lockOnResume) ? "（空闲锁已关，但其余自动锁仍会触发）" : ""}`,
        `策略：主机白名单=${st.policy?.hostEnforcement === "enforce" ? "enforce" : "off"}；未知主机审批=${st.policy?.approveUnknownHosts ? `开（${st.policy?.approvalMode === "dsh" ? "DSH 内审批卡" : "桌面弹窗"}）` : "关"}`,
      ].join("\n");
    },
  });

  register("cred_list", {
    description:
      "列出或搜索凭证明细（只有条目名、用户名、URL 三元组；永不返回密码或备注）。先按关键词搜索，再用返回的完整条目名调用 cred_http / cred_exec / cred_totp。",
    parameters: {
      query: { type: "string", description: "可选关键词，匹配条目名/标题/用户名/URL；留空列出全部" },
      limit: { type: "number", description: "最多返回条数，默认 50，最大 200" },
    },
    async execute(args: { query?: string; limit?: number }, exec?: ToolExecContext) {
      const q = String(args.query || "").trim();
      const limit = Math.max(1, Math.min(200, Math.floor(Number(args.limit) || 50)));
      const signal = exec?.signal;
      const r = q
        ? await client.call("GET", "/search?q=" + encodeURIComponent(q), undefined, 30_000, signal)
        : await client.call("GET", "/list", undefined, 30_000, signal);
      if (r.status !== 200) return brokerErrorText(r);
      const items: any[] = Array.isArray(r.json?.items) ? r.json.items : [];
      const shown = items.slice(0, limit);
      const lines = [
        `共 ${items.length} 条${items.length > shown.length ? `，显示前 ${shown.length} 条（可用 query 缩小范围或调大 limit）` : ""}：`,
        ...shown.map((it) => `- ${it.path || it.title} | 用户名=${it.username || "-"} | URL=${it.url || "-"}`),
      ];
      return lines.join("\n");
    },
  });

  register("cred_http", {
    description:
      "通过凭证桥请求一个 HTTP(S) API：broker 把条目密码放进认证头（auth=none|bearer|basic）或 headers/body 里的 {secret}/{username} 占位符，密码不进命令行/对话，响应自动脱敏。这是首选方式（优于用 curl 传 {secret}）。条目默认只允许访问其 URL 的 host 与策略白名单；未知 host 可能 403 或等待审批。返回 HTTP 状态、响应头与响应体。",
    parameters: {
      entry: { type: "string", required: true, description: "凭据条目名（cred_list 返回的 path）" },
      url: { type: "string", required: true, description: "完整的 http:// 或 https:// URL" },
      method: { type: "string", description: "GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS，默认 GET" },
      auth: { type: "string", description: "none（默认）| bearer | basic；basic 用条目的用户名 + 密码" },
      headers: { type: "string", description: "可选：JSON 对象字符串，如 {\"X-Api-Key\":\"{secret}\"}；值里可用 {secret}/{username}" },
      body: { type: "string", description: "可选请求体文本；可含 {secret}" },
      timeout_sec: { type: "number", description: "可选超时秒数（1-300，默认 60）" },
      follow_redirects: { type: "boolean", description: "是否跟随重定向，默认 false；只允许同主机（不跨 host、不降级 HTTPS）" },
    },
    async execute(args: any, exec?: ToolExecContext) {
      const entry = String(args.entry || "").trim();
      const url = String(args.url || "").trim();
      if (!entry || !url) return "entry 与 url 必填。";
      let headers: Record<string, string> = {};
      if (args.headers) {
        try {
          const parsed = JSON.parse(String(args.headers));
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            for (const [k, v] of Object.entries(parsed)) headers[String(k)] = String(v);
          } else return "headers 必须是 JSON 对象，例如 {\"X-Api-Key\":\"{secret}\"}";
        } catch {
          return "headers 不是合法 JSON，例如 {\"X-Api-Key\":\"{secret}\"}";
        }
      }
      const payload: any = {
        entry,
        url,
        method: String(args.method || "GET").toUpperCase(),
        auth: String(args.auth || "none").toLowerCase(),
        headers,
      };
      if (args.body !== undefined && args.body !== null) payload.body = String(args.body);
      if (args.follow_redirects === true) payload.follow_redirects = true;
      const secs = Math.max(1, Math.min(300, Number(args.timeout_sec) || 60));
      payload.timeout_sec = secs;
      const r = await client.call("POST", "/http", payload, secs * 1000 + 15_000, exec?.signal);
      if (r.status !== 200) return brokerErrorText(r, "（403=主机策略或审批被拒；404=条目不存在或无密码字段）");
      const j = r.json || {};
      const head = Array.isArray(j.headers)
        ? (j.headers as [string, string][]).slice(0, 30).map(([k, v]) => `${k}: ${v}`).join("\n")
        : "";
      const bodyText = clip(j.body, 16_000);
      const cut = j.truncated || String(j.body ?? "").length > 16_000;
      return `HTTP ${j.status}${cut ? "（响应体已截断）" : ""}\n${head}\n\n${bodyText}`;
    },
  });

  register("cred_exec", {
    description:
      "用凭据桥执行白名单命令（curl / ssh / mysql / psql / sqlcmd）：argv[0] 必须是白名单里的命令名（如 curl），不能带路径；argv 里的 {secret} 由 broker 替换成条目密码，stdout/stderr 自动脱敏；不能用 shell、解释器或 ssh 跳板。curl 的代理/重定向/改写目标选项以及 mysql/psql 的默认/DSN 主机都会按主机策略校验。优先用 cred_http 发 HTTP；仅在需要 curl 特殊参数、ssh 或数据库客户端时使用。密码会被替换进子进程 argv（进程表可能短暂可见），敏感场景用 stdin_secret=true 走 stdin。返回 rc、stdout、stderr。",
    parameters: {
      entry: { type: "string", required: true, description: "凭据条目名（cred_list 返回的 path）" },
      argv: { type: "array", required: true, items: { type: "string" }, description: "完整命令参数数组，argv[0] 只能是白名单命令名（不能是路径），如 [\"curl\",\"-s\",\"-u\",\"user:{secret}\",\"https://…\"]" },
      stdin_secret: { type: "boolean", description: "true 时把密码作为 stdin 第一行（如 mysql -u root），而不是替换 {secret}" },
    },
    async execute(args: any, exec?: ToolExecContext) {
      const entry = String(args.entry || "").trim();
      const argv = Array.isArray(args.argv) ? args.argv.map((x: unknown) => String(x)) : [];
      if (!entry || argv.length === 0) return "entry 与 argv 必填。";
      const r = await client.call(
        "POST",
        "/exec",
        { entry, argv, stdin_secret: args.stdin_secret === true },
        75_000,
        exec?.signal,
      );
      if (r.status !== 200) return brokerErrorText(r, "（403=命令不在白名单/参数被禁/主机不允许；404=条目不存在）");
      const j = r.json || {};
      return `rc=${j.rc}\n--- stdout ---\n${clip(j.stdout, 16_000)}\n--- stderr ---\n${clip(j.stderr, 6_000)}`;
    },
  });

  register("cred_totp", {
    description:
      "取条目当前的 TOTP 一次性验证码（6-8 位）与剩余秒数。只返回验证码，不返回 TOTP 种子；条目没设置 TOTP 会报错。验证码会进入模型上下文（短时有效）。",
    parameters: {
      entry: { type: "string", required: true, description: "凭据条目名（cred_list 返回的 path）" },
    },
    async execute(args: { entry?: string }, exec?: ToolExecContext) {
      const entry = String(args.entry || "").trim();
      if (!entry) return "entry 必填。";
      const r = await client.call("GET", "/totp?entry=" + encodeURIComponent(entry), undefined, 30_000, exec?.signal);
      if (r.status !== 200) return brokerErrorText(r, "（404=该条目不存在或没设置 TOTP）");
      const j = r.json || {};
      return `一次性验证码：${j.code}（剩余 ${j.remaining ?? "?"} 秒，周期 ${j.period ?? 30} 秒）`;
    },
  });

  register("cred_audit", {
    description:
      "查看凭证桥审计日志或校验哈希链。action=tail（默认）返回最近 N 条（默认 30，最大 200），只含动作、条目名、命令占位符、状态码、字节数，绝不含密码；action=verify 重算整条哈希链，若被篡改会指出 first_bad 行号。",
    parameters: {
      action: { type: "string", description: "tail（默认）| verify" },
      limit: { type: "number", description: "tail 的条数，默认 30，最大 200" },
    },
    async execute(args: { action?: string; limit?: number }, exec?: ToolExecContext) {
      const action = String(args.action || "tail").toLowerCase();
      if (action === "verify") {
        const r = await client.call("POST", "/audit/verify", {}, 30_000, exec?.signal);
        if (r.status !== 200) return brokerErrorText(r);
        return JSON.stringify(r.json);
      }
      const n = Math.max(1, Math.min(200, Math.floor(Number(args.limit) || 30)));
      const r = await client.call("GET", "/audit?tail=" + n, undefined, 15_000, exec?.signal);
      if (r.status !== 200) return brokerErrorText(r);
      const items: any[] = Array.isArray(r.json?.items) ? r.json.items : [];
      return items.map((it) => JSON.stringify(it)).join("\n") || "（审计为空）";
    },
  });
}
