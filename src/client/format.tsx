import { useLang, type Lang } from "./i18n";
import type { AuditRecord } from "./api";

export const ACTIONS: Record<string, { zh: string; en: string }> = {
  exec: { zh: "执行命令", en: "Run command" },
  http: { zh: "HTTP 请求", en: "HTTP request" },
  list: { zh: "列出条目", en: "List entries" },
  search: { zh: "搜索条目", en: "Search entries" },
  unlock: { zh: "解锁", en: "Unlock" },
  "unlock+remember": { zh: "解锁并记住", en: "Unlock + remember" },
  remember: { zh: "记住主密码", en: "Remember master" },
  lock: { zh: "锁定", en: "Lock" },
  "auto-lock": { zh: "自动锁定", en: "Auto-lock" },
  start: { zh: "启动", en: "Start" },
  stop: { zh: "停止", en: "Stop" },
  totp: { zh: "取 TOTP", en: "TOTP code" },
  add: { zh: "新增条目", en: "Add entry" },
  edit: { zh: "修改条目", en: "Edit entry" },
  attach: { zh: "添加附件", en: "Attach file" },
  mkdir: { zh: "新建分组", en: "Create group" },
  "ssh-load": { zh: "载入 SSH 密钥", en: "Load SSH key" },
  "ssh-clear": { zh: "清空 SSH 密钥", en: "Clear SSH keys" },
  "ssh-list": { zh: "查看 SSH 密钥", en: "List SSH keys" },
  forget: { zh: "忘记主密码", en: "Forget master" },
  approve: { zh: "审批", en: "Approval" },
  "approve-decide": { zh: "审批决定", en: "Approval decision" },
  "grants-revoke": { zh: "撤销授权", en: "Revoke grant" },
  "audit-verify": { zh: "校验审计链", en: "Verify audit chain" },
  "policy-save": { zh: "保存策略", en: "Save policy" },
  reload: { zh: "重载配置", en: "Reload config" },
  index: { zh: "重建索引", en: "Rebuild index" },
  shutdown: { zh: "关闭 broker", en: "Shutdown" },
};

export function actionLabel(action: string, lang: Lang): string {
  const a = ACTIONS[action];
  if (!a) return action || "—";
  return lang === "zh" ? a.zh : a.en;
}

export function fmtUptime(sec: number): string {
  const s = Math.max(0, Math.floor(sec || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

export function clip(s: string, n: number): string {
  return s.length > n ? s.slice(0, n) + "…" : s;
}

export function toMillis(value: string | number | null | undefined): number | null {
  if (value === null || value === undefined) return null;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    return value < 1e12 ? value * 1000 : value;
  }
  const text = value.trim();
  if (!text) return null;
  const numeric = Number(text);
  if (Number.isFinite(numeric) && text.length < 14) return toMillis(numeric);
  const ms = Date.parse(text);
  return Number.isFinite(ms) ? ms : null;
}

export function fmtRelative(value: string | number | null | undefined, lang: Lang, nowMs = Date.now()): string {
  const ms = toMillis(value);
  if (ms === null) return "—";
  const diff = Math.max(0, Math.floor((nowMs - ms) / 1000));
  if (diff < 10) return lang === "zh" ? "刚刚" : "just now";
  if (diff < 60) return lang === "zh" ? `${diff} 秒前` : `${diff}s ago`;
  const min = Math.floor(diff / 60);
  if (min < 60) return lang === "zh" ? `${min} 分钟前` : `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return lang === "zh" ? `${hr} 小时前` : `${hr}h ago`;
  const days = Math.floor(hr / 24);
  if (days < 30) return lang === "zh" ? `${days} 天前` : `${days}d ago`;
  return new Date(ms).toLocaleDateString(lang === "zh" ? "zh-CN" : "en-US");
}

export function fmtDateTime(value: string | number | null | undefined): string {
  const ms = toMillis(value);
  if (ms === null) return "—";
  return new Date(ms).toLocaleString();
}

export function fmtClock(value: string | number | null | undefined): string {
  const ms = toMillis(value);
  if (ms === null) return "—";
  return new Date(ms).toLocaleTimeString();
}

export function auditSummary(it: AuditRecord): { detail: string; kind: "ok" | "bad" | "neutral"; status: string } {
  const parts: string[] = [];
  if (it.entry) parts.push(it.entry);
  if (Array.isArray(it.argv) && it.argv.length) parts.push(clip(it.argv[0] + " " + it.argv.slice(1).join(" "), 120));
  if (it.method || it.host) parts.push([it.method, it.host].filter(Boolean).join(" "));
  if (it.q) parts.push(`“${clip(String(it.q), 40)}”`);
  let detail = parts.join(" · ");
  let kind: "ok" | "bad" | "neutral" = "neutral";
  let status = "";
  if (it.blocked) {
    kind = "bad";
    status = "blocked";
    detail += ` — ${clip(String(it.blocked), 120)}`;
  } else if (it.error) {
    kind = "bad";
    status = "error";
    detail += ` — ${clip(String(it.error), 120)}`;
  } else if (typeof it.rc === "number") {
    kind = it.rc === 0 ? "ok" : "bad";
    status = `rc=${it.rc}`;
  } else if (typeof it.status === "number" && it.action === "http") {
    kind = it.status >= 200 && it.status < 400 ? "ok" : "bad";
    status = `HTTP ${it.status}`;
  } else if (it.action === "approve") {
    status = String(it.choice || "");
    kind = it.choice === "deny" ? "bad" : "ok";
  } else if (it.action === "approve-decide") {
    status = String(it.choice || "");
    kind = it.ok === false ? "bad" : "neutral";
  } else if (it.action === "policy-save") {
    status = it.ok === false ? "failed" : "ok";
    kind = it.ok === false ? "bad" : "ok";
    if (it.error) detail += ` — ${clip(String(it.error), 120)}`;
  } else if (typeof it.ok === "boolean") {
    status = it.ok ? "ok" : "failed";
    kind = it.ok ? "ok" : "bad";
    if (it.action === "auto-lock" && it.reason) {
      detail += ` · ${String(it.reason)}`;
      if (it.idle_minutes !== undefined) detail += ` (${it.idle_minutes} min)`;
    }
  } else if (typeof it.n === "number") {
    status = `${it.n} 条`;
  }
  return { detail, kind, status };
}

export function AuditRow({ it }: { it: AuditRecord }) {
  const lang = useLang();
  const s = auditSummary(it);
  return (
    <div className="kpb-audit-row">
      <div className="kpb-audit-time" title={fmtDateTime(it.ts)}>
        {fmtRelative(it.ts, lang)}
      </div>
      <div className="kpb-audit-main">
        <span className="kpb-audit-action">{actionLabel(it.action || "", lang)}</span>
        <span className="kpb-audit-detail">{s.detail || "—"}</span>
      </div>
      <div className={`kpb-audit-status ${s.kind === "ok" ? "ok" : s.kind === "bad" ? "bad" : ""}`}>
        {s.status || (it.seq ? `#${it.seq}` : "·")}
      </div>
    </div>
  );
}
