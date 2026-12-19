import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const REDACTED = "«REDACTED»";

/** Decode keepassxc-cli output: UTF-8 first, legacy GBK fallback. */
export function decodeBuffer(buf: Buffer): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    try {
      return new TextDecoder("gbk").decode(buf);
    } catch {
      return buf.toString("utf8");
    }
  }
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function localStamp(d = new Date()): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function localIsoOffset(d = new Date()): string {
  const off = -d.getTimezoneOffset();
  const sign = off >= 0 ? "+" : "-";
  const abs = Math.abs(off);
  const hh = String(Math.floor(abs / 60)).padStart(2, "0");
  const mm = String(abs % 60).padStart(2, "0");
  return `${localStamp(d)}${sign}${hh}${mm}`;
}

export function compactStamp(d = new Date()): string {
  return localStamp(d).replace(/[-:T]/g, "");
}

function secretVariants(secret: string): Set<string> {
  const out = new Set<string>();
  if (!secret) return out;
  out.add(secret);
  const buf = Buffer.from(secret, "utf8");
  out.add(buf.toString("base64"));
  out.add(buf.toString("base64url"));
  // Match Python urllib.parse.quote(secret, safe="") / quote_plus(secret).
  // encodeURIComponent leaves !'()* unescaped; Python's always-safe set does not.
  const quoted = encodeURIComponent(secret).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  out.add(quoted);
  out.add(quoted.replace(/%20/g, "+"));
  out.add(JSON.stringify(secret).slice(1, -1));
  out.add(buf.toString("hex"));
  return out;
}

export function redactAll(text: string, secrets: string[]): string {
  if (!text) return text;
  const variants = new Set<string>();
  for (const s of secrets || []) {
    if (!s) continue;
    for (const v of secretVariants(s)) {
      if (!v) continue;
      variants.add(v);
      if (v.endsWith("=")) variants.add(v.replace(/=+$/, ""));
    }
  }
  let out = text;
  for (const v of [...variants].sort((a, b) => b.length - a.length)) {
    if (v) out = out.split(v).join(REDACTED);
  }
  return out;
}

export function redact(text: string, secret: string): string {
  return redactAll(text, [secret]);
}

const ATTACH_RE = /^\s+(.+?)\s+\((\d+)\s*B\)\s*$/;
const ATTACH_HEAD = /^\s*(附件|Attachments?)\s*[:：]\s*$/i;

export function parseAttachments(text: string): { name: string; bytes: number }[] {
  const out: { name: string; bytes: number }[] = [];
  let started = false;
  for (const line of text.replace(/\r\n/g, "\n").split("\n")) {
    if (ATTACH_HEAD.test(line)) {
      started = true;
      continue;
    }
    if (!started) continue;
    const m = ATTACH_RE.exec(line);
    if (m) out.push({ name: m[1].trim(), bytes: Number(m[2]) });
  }
  return out;
}

/** Best-effort overwrite then unlink a temporary private-key file. */
export function secureUnlink(file: string): void {
  try {
    const st = fs.statSync(file);
    const fd = fs.openSync(file, "r+");
    try {
      fs.writeSync(fd, crypto.randomBytes(st.size), 0, st.size, 0);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    /* best effort */
  }
  for (let i = 0; i < 3; i++) {
    try {
      fs.unlinkSync(file);
      return;
    } catch (e: any) {
      if (e?.code === "ENOENT") return;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
    }
  }
}

/** Parse `keepassxc-cli ls -R` indentation into `group/entry` paths. */
export function parseLs(text: string): string[] {
  const out: string[] = [];
  const stack: { indent: number; name: string }[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    const name = line.trim();
    while (stack.length && stack[stack.length - 1].indent >= indent) stack.pop();
    if (name.endsWith("/")) stack.push({ indent, name: name.slice(0, -1) });
    else out.push([...stack.map((s) => s.name), name].join("/"));
  }
  return out;
}

// ---------------------------------------------------------------- XML
// Small purpose-built parser for `keepassxc-cli export -f xml`. We only need
// Group/Entry/String/Key/Value; metadata, history and binary blobs are ignored.

interface XmlNode {
  name: string;
  text: string;
  children: XmlNode[];
}

function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (_m, ent: string) => {
    const e = ent.toLowerCase();
    if (e === "amp") return "&";
    if (e === "lt") return "<";
    if (e === "gt") return ">";
    if (e === "quot") return '"';
    if (e === "apos") return "'";
    if (e.startsWith("#x")) return String.fromCodePoint(parseInt(e.slice(2), 16));
    if (e.startsWith("#")) return String.fromCodePoint(parseInt(e.slice(1), 10));
    return _m;
  });
}

function parseXml(xml: string): XmlNode {
  const root: XmlNode = { name: "#document", text: "", children: [] };
  const stack: XmlNode[] = [root];
  let i = 0;
  const n = xml.length;
  while (i < n) {
    const lt = xml.indexOf("<", i);
    if (lt < 0) {
      const top = stack[stack.length - 1];
      top.text += decodeEntities(xml.slice(i));
      break;
    }
    if (lt > i) stack[stack.length - 1].text += decodeEntities(xml.slice(i, lt));
    if (xml.startsWith("<!--", lt)) {
      const end = xml.indexOf("-->", lt + 4);
      i = end < 0 ? n : end + 3;
      continue;
    }
    if (xml.startsWith("<![CDATA[", lt)) {
      const end = xml.indexOf("]]>", lt + 9);
      const stop = end < 0 ? n : end;
      stack[stack.length - 1].text += xml.slice(lt + 9, stop);
      i = end < 0 ? n : end + 3;
      continue;
    }
    if (xml.startsWith("<?", lt) || xml.startsWith("<!", lt)) {
      // Processing instruction or DOCTYPE (skip a possible [...] internal subset).
      let j = lt + 2;
      let bracket = 0;
      while (j < n) {
        const ch = xml[j];
        if (ch === "[") bracket++;
        else if (ch === "]") bracket--;
        else if (ch === ">" && bracket <= 0) {
          j++;
          break;
        }
        j++;
      }
      i = j;
      continue;
    }
    const gt = xml.indexOf(">", lt + 1);
    if (gt < 0) break;
    const raw = xml.slice(lt + 1, gt).trim();
    i = gt + 1;
    if (!raw) continue;
    if (raw.startsWith("/")) {
      const name = raw.slice(1).trim();
      // Tolerate malformed nesting by popping until the matching tag.
      for (let k = stack.length - 1; k > 0; k--) {
        if (stack[k].name === name) {
          stack.length = k;
          break;
        }
      }
      continue;
    }
    const selfClosing = raw.endsWith("/");
    const body = selfClosing ? raw.slice(0, -1).trim() : raw;
    const name = body.split(/\s+/)[0];
    if (!name) continue;
    const node: XmlNode = { name, text: "", children: [] };
    stack[stack.length - 1].children.push(node);
    if (!selfClosing) stack.push(node);
  }
  return root;
}

function child(node: XmlNode, name: string): XmlNode | undefined {
  return node.children.find((c) => c.name === name);
}

export interface ExportItem {
  path: string;
  title: string;
  username: string;
  url: string;
  has_totp: boolean;
  notes: string;
}

/**
 * Parse `keepassxc-cli export -f xml` into metadata rows. Password fields are
 * skipped by key name and never stored; TOTP seeds/values are only reduced to
 * a boolean `has_totp`.
 */
export function parseExportXml(xml: string): ExportItem[] {
  const doc = parseXml(xml);
  const kp = child(doc, "KeePassFile");
  const root = kp ? child(kp, "Root") : undefined;
  if (!root) throw new Error("凭证库导出格式无法识别（缺少 Root）");
  const items: ExportItem[] = [];
  const walk = (group: XmlNode, prefix: string, isRoot = false): void => {
    const name = (child(group, "Name")?.text ?? "").trim();
    const groupPath = isRoot ? prefix : prefix ? `${prefix}/${name}` : name;
    for (const e of group.children.filter((c) => c.name === "Entry")) {
      const kv: Record<string, string> = {};
      for (const s of e.children.filter((c) => c.name === "String")) {
        const k = (child(s, "Key")?.text ?? "").trim();
        if (!k || k === "Password") continue;
        kv[k] = child(s, "Value")?.text ?? "";
      }
      const title = kv.Title ?? "";
      items.push({
        path: groupPath ? `${groupPath}/${title}` : title,
        title,
        username: kv.UserName ?? "",
        url: kv.URL ?? "",
        has_totp: Boolean((kv.otp ?? kv["TOTP Seed"] ?? "").trim()),
        notes: kv.Notes ?? "",
      });
    }
    for (const g of group.children.filter((c) => c.name === "Group")) walk(g, groupPath);
  };
  for (const g of root.children.filter((c) => c.name === "Group")) walk(g, "", true);
  return items;
}

// ---------------------------------------------------------------- JSON raw numbers
// Audit hashes are SHA-256 over Python's sorted-key JSON. Existing logs may hold
// floats such as 30.0; JSON.parse would turn that into 30 and change the hash.
// Keep the original numeric lexeme for verification so pre-0.4 chains still verify.

export class RawNumber {
  constructor(public readonly raw: string) {}
  valueOf(): number {
    return Number(this.raw);
  }
  toString(): string {
    return this.raw;
  }
}

export function parseJsonRawNumbers(text: string): any {
  let i = 0;
  const n = text.length;
  const ws = () => {
    while (i < n && (text[i] === " " || text[i] === "\n" || text[i] === "\r" || text[i] === "\t")) i++;
  };
  const parseString = (): string => {
    const start = i;
    i++;
    while (i < n) {
      const ch = text[i];
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === '"') {
        i++;
        return JSON.parse(text.slice(start, i));
      }
      i++;
    }
    throw new SyntaxError("unterminated string");
  };
  const value = (): any => {
    ws();
    const ch = text[i];
    if (ch === "{") {
      i++;
      const obj: Record<string, any> = {};
      ws();
      if (text[i] === "}") {
        i++;
        return obj;
      }
      while (i < n) {
        ws();
        if (text[i] !== '"') throw new SyntaxError("expected key");
        const k = parseString();
        ws();
        if (text[i] !== ":") throw new SyntaxError("expected colon");
        i++;
        obj[k] = value();
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "}") {
          i++;
          return obj;
        }
        throw new SyntaxError("expected comma or brace");
      }
      throw new SyntaxError("unterminated object");
    }
    if (ch === "[") {
      i++;
      const arr: any[] = [];
      ws();
      if (text[i] === "]") {
        i++;
        return arr;
      }
      while (i < n) {
        arr.push(value());
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "]") {
          i++;
          return arr;
        }
        throw new SyntaxError("expected comma or bracket");
      }
      throw new SyntaxError("unterminated array");
    }
    if (ch === '"') return parseString();
    if (text.startsWith("true", i)) {
      i += 4;
      return true;
    }
    if (text.startsWith("false", i)) {
      i += 5;
      return false;
    }
    if (text.startsWith("null", i)) {
      i += 4;
      return null;
    }
    const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(i));
    if (!m) throw new SyntaxError(`unexpected token at ${i}`);
    i += m[0].length;
    return new RawNumber(m[0]);
  };
  const out = value();
  ws();
  if (i !== n) throw new SyntaxError("trailing characters");
  return out;
}

/** Deterministic JSON compatible with Python json.dumps(sort_keys=True, ensure_ascii=False, separators=(",", ":")). */
export function canonicalJson(v: any): string {
  if (v === null || v === undefined) return "null";
  if (v instanceof RawNumber) return v.raw;
  const t = typeof v;
  if (t === "number") {
    if (!Number.isFinite(v)) return "null";
    return JSON.stringify(v);
  }
  if (t === "boolean") return v ? "true" : "false";
  if (t === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  if (t === "object") {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
  }
  return "null";
}

export function sha256Hex(text: string | Buffer): string {
  return crypto.createHash("sha256").update(text).digest("hex");
}

export function validateEntryArg(entry: string): string | null {
  if (!entry || entry.startsWith("-")) return "entry 非法";
  return null;
}

export function safeFileName(input: string): string {
  return path.basename(input);
}
