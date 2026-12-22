import fs from "node:fs";
import path from "node:path";
import { canonicalJson, compactStamp, localIsoOffset, parseJsonRawNumbers, RawNumber, sha256Hex } from "./util";

export function auditHash(rec: Record<string, any>): string {
  const body: Record<string, any> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (k !== "hash") body[k] = v;
  }
  return sha256Hex(canonicalJson(body));
}

export interface AuditVerifyResult {
  ok: boolean;
  lines: number;
  first_bad: number | null;
  error: string | null;
}

/** Recompute the hash chain of an audit log file (read-only). */
export function verifyAudit(file: string): AuditVerifyResult {
  let text: string;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (e: any) {
    return { ok: false, lines: 0, first_bad: null, error: String(e?.message || e) };
  }
  let prev = "0".repeat(64);
  let n = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    if (!rawLine.trim()) continue;
    n++;
    let rec: any;
    try {
      rec = parseJsonRawNumbers(rawLine);
    } catch {
      return { ok: false, lines: n - 1, first_bad: n, error: "不是合法 JSON" };
    }
    if (!rec || typeof rec !== "object" || Array.isArray(rec)) {
      return { ok: false, lines: n - 1, first_bad: n, error: "哈希链断裂或整行被改" };
    }
    const seq = rec.seq instanceof RawNumber ? Number(rec.seq.raw) : rec.seq;
    if (seq !== n || rec.prev !== prev || rec.hash !== auditHash(rec)) {
      return { ok: false, lines: n - 1, first_bad: n, error: "哈希链断裂或整行被改" };
    }
    prev = String(rec.hash);
  }
  if (n === 0) return { ok: false, lines: 0, first_bad: null, error: "审计日志不存在或为空" };
  return { ok: true, lines: n, first_bad: null, error: null };
}

export class AuditLog {
  readonly auditFile: string;
  private seq = 0;
  private hash = "0".repeat(64);
  private ready = false;

  constructor(readonly stateDir: string) {
    this.auditFile = path.join(stateDir, "audit.log");
  }

  private init(): void {
    this.ready = true;
    this.seq = 0;
    this.hash = "0".repeat(64);
    let lines: string[];
    try {
      lines = fs.readFileSync(this.auditFile, "utf8").split(/\r?\n/).filter((l) => l.trim());
    } catch {
      return;
    }
    if (!lines.length) return;
    try {
      const first = JSON.parse(lines[0]);
      const last = JSON.parse(lines[lines.length - 1]);
      if (!("hash" in first) || !("hash" in last)) throw new Error("legacy audit log");
      this.seq = Number(last.seq ?? lines.length);
      this.hash = String(last.hash);
    } catch {
      // Legacy unchained log: rename to audit.log.legacy-<timestamp> (never delete).
      try {
        fs.renameSync(this.auditFile, `${this.auditFile}.legacy-${compactStamp()}`);
      } catch {
        /* ignore */
      }
      this.seq = 0;
      this.hash = "0".repeat(64);
    }
  }

  append(rec: Record<string, any>): boolean {
    const row: Record<string, any> = { ...rec };
    if (!row.ts) row.ts = localIsoOffset();
    if (!this.ready) this.init();
    row.seq = this.seq + 1;
    row.prev = this.hash;
    row.hash = auditHash(row);
    try {
      fs.mkdirSync(this.stateDir, { recursive: true });
      fs.appendFileSync(this.auditFile, JSON.stringify(row) + "\n", "utf8");
      this.seq = row.seq;
      this.hash = row.hash;
      return true;
    } catch (e: any) {
      // Silent audit loss is unacceptable; shout on stderr.
      console.error(`[kp-broker] 审计日志写入失败: ${e?.message || e}`);
      return false;
    }
  }
}
