// src/broker/main.ts
import crypto5 from "node:crypto";
import fs8 from "node:fs";
import path8 from "node:path";
import readline2 from "node:readline";
import { fileURLToPath as fileURLToPath2 } from "node:url";

// src/broker/audit.ts
import fs2 from "node:fs";
import path from "node:path";

// src/broker/util.ts
import crypto from "node:crypto";
import fs from "node:fs";
var REDACTED = "\xABREDACTED\xBB";
function decodeBuffer(buf) {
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
function localStamp(d = /* @__PURE__ */ new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function localIsoOffset(d = /* @__PURE__ */ new Date()) {
  const off = -d.getTimezoneOffset();
  const sign = off >= 0 ? "+" : "-";
  const abs = Math.abs(off);
  const hh = String(Math.floor(abs / 60)).padStart(2, "0");
  const mm = String(abs % 60).padStart(2, "0");
  return `${localStamp(d)}${sign}${hh}${mm}`;
}
function compactStamp(d = /* @__PURE__ */ new Date()) {
  return localStamp(d).replace(/[-:T]/g, "");
}
function secretVariants(secret) {
  const out = /* @__PURE__ */ new Set();
  if (!secret) return out;
  out.add(secret);
  const buf = Buffer.from(secret, "utf8");
  out.add(buf.toString("base64"));
  out.add(buf.toString("base64url"));
  const quoted = encodeURIComponent(secret).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  out.add(quoted);
  out.add(quoted.replace(/%20/g, "+"));
  out.add(JSON.stringify(secret).slice(1, -1));
  out.add(buf.toString("hex"));
  return out;
}
function redactAll(text, secrets) {
  if (!text) return text;
  const variants = /* @__PURE__ */ new Set();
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
var ATTACH_RE = /^\s+(.+?)\s+\((\d+)\s*B\)\s*$/;
var ATTACH_HEAD = /^\s*(附件|Attachments?)\s*[:：]\s*$/i;
function parseAttachments(text) {
  const out = [];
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
function secureUnlink(file) {
  try {
    const st = fs.statSync(file);
    const fd = fs.openSync(file, "r+");
    try {
      fs.writeSync(fd, crypto.randomBytes(st.size), 0, st.size, 0);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
  }
  for (let i = 0; i < 3; i++) {
    try {
      fs.unlinkSync(file);
      return;
    } catch (e) {
      if (e?.code === "ENOENT") return;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
    }
  }
}
function parseLs(text) {
  const out = [];
  const stack = [];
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
function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (_m, ent) => {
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
function parseXml(xml) {
  const root = { name: "#document", text: "", children: [] };
  const stack = [root];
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
      const name2 = raw.slice(1).trim();
      for (let k = stack.length - 1; k > 0; k--) {
        if (stack[k].name === name2) {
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
    const node = { name, text: "", children: [] };
    stack[stack.length - 1].children.push(node);
    if (!selfClosing) stack.push(node);
  }
  return root;
}
function child(node, name) {
  return node.children.find((c) => c.name === name);
}
function parseExportXml(xml) {
  const doc = parseXml(xml);
  const kp = child(doc, "KeePassFile");
  const root = kp ? child(kp, "Root") : void 0;
  if (!root) throw new Error("\u51ED\u8BC1\u5E93\u5BFC\u51FA\u683C\u5F0F\u65E0\u6CD5\u8BC6\u522B\uFF08\u7F3A\u5C11 Root\uFF09");
  const items = [];
  const walk = (group, prefix, isRoot = false) => {
    const name = (child(group, "Name")?.text ?? "").trim();
    const groupPath = isRoot ? prefix : prefix ? `${prefix}/${name}` : name;
    for (const e of group.children.filter((c) => c.name === "Entry")) {
      const kv = {};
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
        notes: kv.Notes ?? ""
      });
    }
    for (const g of group.children.filter((c) => c.name === "Group")) walk(g, groupPath);
  };
  for (const g of root.children.filter((c) => c.name === "Group")) walk(g, "", true);
  return items;
}
var RawNumber = class {
  constructor(raw) {
    this.raw = raw;
  }
  raw;
  valueOf() {
    return Number(this.raw);
  }
  toString() {
    return this.raw;
  }
};
function parseJsonRawNumbers(text) {
  let i = 0;
  const n = text.length;
  const ws = () => {
    while (i < n && (text[i] === " " || text[i] === "\n" || text[i] === "\r" || text[i] === "	")) i++;
  };
  const parseString = () => {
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
  const value = () => {
    ws();
    const ch = text[i];
    if (ch === "{") {
      i++;
      const obj = {};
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
      const arr = [];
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
function canonicalJson(v) {
  if (v === null || v === void 0) return "null";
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
    const keys = Object.keys(v).filter((k) => v[k] !== void 0).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
  }
  return "null";
}
function sha256Hex(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

// src/broker/audit.ts
function auditHash(rec) {
  const body = {};
  for (const [k, v] of Object.entries(rec)) {
    if (k !== "hash") body[k] = v;
  }
  return sha256Hex(canonicalJson(body));
}
function verifyAudit(file) {
  let text;
  try {
    text = fs2.readFileSync(file, "utf8");
  } catch (e) {
    return { ok: false, lines: 0, first_bad: null, error: String(e?.message || e) };
  }
  let prev = "0".repeat(64);
  let n = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    if (!rawLine.trim()) continue;
    n++;
    let rec;
    try {
      rec = parseJsonRawNumbers(rawLine);
    } catch {
      return { ok: false, lines: n - 1, first_bad: n, error: "\u4E0D\u662F\u5408\u6CD5 JSON" };
    }
    if (!rec || typeof rec !== "object" || Array.isArray(rec)) {
      return { ok: false, lines: n - 1, first_bad: n, error: "\u54C8\u5E0C\u94FE\u65AD\u88C2\u6216\u6574\u884C\u88AB\u6539" };
    }
    const seq = rec.seq instanceof RawNumber ? Number(rec.seq.raw) : rec.seq;
    if (seq !== n || rec.prev !== prev || rec.hash !== auditHash(rec)) {
      return { ok: false, lines: n - 1, first_bad: n, error: "\u54C8\u5E0C\u94FE\u65AD\u88C2\u6216\u6574\u884C\u88AB\u6539" };
    }
    prev = String(rec.hash);
  }
  if (n === 0) return { ok: false, lines: 0, first_bad: null, error: "\u5BA1\u8BA1\u65E5\u5FD7\u4E0D\u5B58\u5728\u6216\u4E3A\u7A7A" };
  return { ok: true, lines: n, first_bad: null, error: null };
}
var AuditLog = class {
  constructor(stateDir) {
    this.stateDir = stateDir;
    this.auditFile = path.join(stateDir, "audit.log");
  }
  stateDir;
  auditFile;
  seq = 0;
  hash = "0".repeat(64);
  ready = false;
  init() {
    this.ready = true;
    this.seq = 0;
    this.hash = "0".repeat(64);
    let lines;
    try {
      lines = fs2.readFileSync(this.auditFile, "utf8").split(/\r?\n/).filter((l) => l.trim());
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
      try {
        fs2.renameSync(this.auditFile, `${this.auditFile}.legacy-${compactStamp()}`);
      } catch {
      }
      this.seq = 0;
      this.hash = "0".repeat(64);
    }
  }
  append(rec) {
    const row = { ...rec };
    if (!row.ts) row.ts = localIsoOffset();
    if (!this.ready) this.init();
    row.seq = this.seq + 1;
    row.prev = this.hash;
    row.hash = auditHash(row);
    try {
      fs2.mkdirSync(this.stateDir, { recursive: true });
      fs2.appendFileSync(this.auditFile, JSON.stringify(row) + "\n", "utf8");
      this.seq = row.seq;
      this.hash = row.hash;
      return true;
    } catch (e) {
      console.error(`[kp-broker] \u5BA1\u8BA1\u65E5\u5FD7\u5199\u5165\u5931\u8D25: ${e?.message || e}`);
      return false;
    }
  }
};

// src/broker/broker.ts
import crypto3 from "node:crypto";
import fs5 from "node:fs";
import path5 from "node:path";

// src/broker/errors.ts
var VaultLockedError = class extends Error {
};
var NotFoundError = class extends Error {
};
var ValidationError = class extends Error {
};

// src/broker/security.ts
import path2 from "node:path";
import { domainToASCII } from "node:url";
function progKey(value) {
  let base = path2.basename(String(value ?? "").trim()).toLowerCase();
  if (base.endsWith(".exe")) base = base.slice(0, -4);
  return base;
}
function safeHostname(raw) {
  let host = String(raw ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host.length > 253) throw new Error(`\u65E0\u6CD5\u8BC6\u522B URL \u4E3B\u673A\uFF1A${JSON.stringify(raw)}`);
  if (host.includes(":")) {
    if (!/^[0-9a-f:.]+$/.test(host)) throw new Error(`\u65E0\u6CD5\u8BC6\u522B IPv6 \u4E3B\u673A\uFF1A${JSON.stringify(raw)}`);
    return host;
  }
  const ascii = domainToASCII(host);
  if (!ascii) throw new Error(`\u65E0\u6CD5\u8BC6\u522B URL \u4E3B\u673A\uFF1A${JSON.stringify(raw)}`);
  const lower = ascii.toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$/.test(lower)) {
    throw new Error(`\u65E0\u6CD5\u8BC6\u522B URL \u4E3B\u673A\uFF1A${JSON.stringify(raw)}`);
  }
  return lower;
}
var CURL_DENIED_LONG = /* @__PURE__ */ new Set([
  "--location",
  "--location-trusted",
  "--follow",
  "--connect-to",
  "--resolve",
  "--unix-socket",
  "--abstract-unix-socket",
  "--preproxy",
  "--socks4",
  "--socks4a",
  "--socks5",
  "--socks5-hostname",
  "--proxy1.0",
  "--haproxy-protocol",
  "--proxy-http2"
]);
var CURL_DENIED_SHORT = /* @__PURE__ */ new Set(["x", "L"]);
var CURL_VALUE_OPTIONS_LONG = /* @__PURE__ */ new Set([
  "--abstract-unix-socket",
  "--alt-svc",
  "--aws-sigv4",
  "--cacert",
  "--capath",
  "--cert",
  "--cert-type",
  "--ciphers",
  "--connect-timeout",
  "--connect-to",
  "--continue-at",
  "--cookie",
  "--cookie-jar",
  "--create-file-mode",
  "--crlfile",
  "--curves",
  "--data",
  "--data-ascii",
  "--data-binary",
  "--data-raw",
  "--data-urlencode",
  "--delegation",
  "--dns-interface",
  "--dns-ipv4-addr",
  "--dns-ipv6-addr",
  "--dns-servers",
  "--doh-url",
  "--dump-header",
  "--ech",
  "--egd-file",
  "--engine",
  "--etag-compare",
  "--etag-save",
  "--expect100-timeout",
  "--form",
  "--form-string",
  "--ftp-account",
  "--ftp-alternative-to-user",
  "--ftp-method",
  "--ftp-port",
  "--ftp-ssl-ccc-mode",
  "--header",
  "--help",
  "--hostpubmd5",
  "--hsts",
  "--interface",
  "--keepalive-cnt",
  "--keepalive-time",
  "--key",
  "--key-type",
  "--krb",
  "--limit-rate",
  "--local-port",
  "--login-options",
  "--mail-auth",
  "--mail-from",
  "--mail-rcpt",
  "--max-filesize",
  "--max-redirs",
  "--max-time",
  "--netrc-file",
  "--noproxy",
  "--oauth2-bearer",
  "--output",
  "--output-dir",
  "--pass",
  "--pinnedpubkey",
  "--preproxy",
  "--proto",
  "--proto-default",
  "--proto-redir",
  "--proxy",
  "--proxy-cacert",
  "--proxy-capath",
  "--proxy-cert",
  "--proxy-cert-type",
  "--proxy-ciphers",
  "--proxy-crlfile",
  "--proxy-header",
  "--proxy-key",
  "--proxy-key-type",
  "--proxy-pass",
  "--proxy-service-name",
  "--proxy-ssl-auto-client-cert",
  "--proxy-tls13-ciphers",
  "--proxy-tlsauthtype",
  "--proxy-tlspassword",
  "--proxy-tlsuser",
  "--proxy-tlsv1",
  "--proxy-user",
  "--proxy1.0",
  "--publish-port",
  "--quote",
  "--random-file",
  "--range",
  "--referer",
  "--request",
  "--request-target",
  "--resolve",
  "--retry",
  "--retry-delay",
  "--retry-max-time",
  "--sasl-authzid",
  "--service-name",
  "--socks4",
  "--socks4a",
  "--socks5",
  "--socks5-gssapi-service",
  "--socks5-hostname",
  "--speed-limit",
  "--speed-time",
  "--stderr",
  "--telnet-option",
  "--tftp-blksize",
  "--time-cond",
  "--tls-max",
  "--tls13-ciphers",
  "--tlsauthtype",
  "--tlspassword",
  "--tlsuser",
  "--trace",
  "--trace-ascii",
  "--trace-config",
  "--unix-socket",
  "--upload-file",
  "--user",
  "--user-agent",
  "--variable",
  "--vlan-priority",
  "--write-out"
]);
var CURL_VALUE_OPTIONS_SHORT = new Set("AbcCdDeEFHKmoPQRtTuUwxXyYz".split(""));
function curlShortOptionChars(cluster) {
  const chars = [];
  for (const ch of cluster) {
    chars.push(ch);
    if (CURL_VALUE_OPTIONS_SHORT.has(ch)) break;
  }
  return chars;
}
var CURL_HARD_DENIED_LONG = /* @__PURE__ */ new Set([...CURL_DENIED_LONG, "--config"]);
var CURL_HARD_DENIED_SHORT = /* @__PURE__ */ new Set([...CURL_DENIED_SHORT, "K"]);
var SSH_VALUE_OPTIONS = new Set("BbcDEeFIiJLlmOoPpQRSWw".split(""));
var SSH_FLAG_OPTIONS = new Set("46AaCfGgKkMNnqsTtVvXxYy".split(""));
var SSH_HARD_DENIED_OPTION_CHARS = /* @__PURE__ */ new Map([
  ["J", "ssh \u7684\u8DF3\u677F\u9009\u9879 -J/--jump \u88AB\u7981\u6B62"],
  ["F", "ssh \u7684 -F \u914D\u7F6E\u6587\u4EF6\u9009\u9879\u88AB\u7981\u6B62\uFF08\u53EF\u80FD\u901A\u8FC7 ProxyCommand \u7ED5\u8FC7\u76EE\u6807\u7B56\u7565\uFF09"],
  ["D", "ssh \u7684\u52A8\u6001\u8F6C\u53D1 -D \u88AB\u7981\u6B62\uFF08\u53EF\u7ED5\u8FC7\u76EE\u6807\u4E3B\u673A\u7B56\u7565\uFF09"],
  ["L", "ssh \u7684\u672C\u5730\u8F6C\u53D1 -L \u88AB\u7981\u6B62\uFF08\u53EF\u7ED5\u8FC7\u76EE\u6807\u4E3B\u673A\u7B56\u7565\uFF09"],
  ["R", "ssh \u7684\u8FDC\u7A0B\u8F6C\u53D1 -R \u88AB\u7981\u6B62\uFF08\u53EF\u7ED5\u8FC7\u76EE\u6807\u4E3B\u673A\u7B56\u7565\uFF09"]
]);
var SSH_SAFE_OPTION_KEYWORDS = /* @__PURE__ */ new Set([
  "batchmode",
  "certificatefile",
  "challengeresponseauthentication",
  "ciphers",
  "compression",
  "compressionlevel",
  "connectionattempts",
  "connecttimeout",
  "globalknownhostsfile",
  "hashknownhosts",
  "hostkeyalgorithms",
  "identitiesonly",
  "identityfile",
  "kbdinteractiveauthentication",
  "kexalgorithms",
  "loglevel",
  "macs",
  "numberofpasswordprompts",
  "passwordauthentication",
  "port",
  "preferredauthentications",
  "pubkeyacceptedalgorithms",
  "pubkeyacceptedkeytypes",
  "pubkeyauthentication",
  "rekeylimit",
  "serveralivecountmax",
  "serveraliveinterval",
  "stricthostkeychecking",
  "tcpkeepalive",
  "updatehostkeys",
  "user",
  "userknownhostsfile"
]);
var SSH_HARD_DENIED_SUBSTRINGS = [
  "proxycommand",
  "localcommand",
  "permitlocalcommand",
  "knownhostscommand",
  "identityagent",
  "proxyjump",
  "localforward",
  "remoteforward",
  "dynamicforward"
];
function sshDestinationHost(raw) {
  return normHost(String(raw).replace(/^.*@/, ""));
}
function hostFromHostPort(raw) {
  const s = raw.trim();
  if (!s) return null;
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    return end > 1 ? s.slice(1, end) : null;
  }
  const idx = s.lastIndexOf(":");
  if (idx > 0 && /^\d+$/.test(s.slice(idx + 1))) return s.slice(0, idx);
  return s;
}
function sshOptionKeyword(value) {
  const m = /^\s*([A-Za-z][A-Za-z0-9]*)/.exec(value);
  return m ? m[1].toLowerCase() : null;
}
function parseSshArgs(args) {
  const hosts = [];
  const options = [];
  const add = (h) => {
    const n = normHost(h);
    if (n && !hosts.includes(n)) hosts.push(n);
  };
  let i = 0;
  while (i < args.length) {
    const a = args[i];
    if (a === "--") {
      const dest = args[i + 1];
      if (dest !== void 0) add(sshDestinationHost(dest));
      return { hosts, options, error: null };
    }
    if (a.startsWith("-") && a.length > 1) {
      for (let j = 1; j < a.length; j++) {
        const ch = a[j];
        if (SSH_VALUE_OPTIONS.has(ch)) {
          let value;
          if (j + 1 < a.length) {
            value = a.slice(j + 1);
          } else {
            i++;
            if (i >= args.length) return { hosts, options, error: `ssh \u9009\u9879 -${ch} \u7F3A\u5C11\u53C2\u6570` };
            value = args[i];
          }
          options.push({ name: ch, value });
          if (ch === "W") {
            const h = hostFromHostPort(value);
            if (!h) return { hosts, options, error: `\u65E0\u6CD5\u8BC6\u522B ssh -W \u76EE\u6807\uFF1A${JSON.stringify(value)}` };
            add(normHost(h));
          }
          break;
        }
        if (SSH_FLAG_OPTIONS.has(ch)) {
          options.push({ name: ch, value: null });
          continue;
        }
        return { hosts, options, error: `\u4E0D\u652F\u6301\u7684 ssh \u9009\u9879 -${ch}` };
      }
      i++;
      continue;
    }
    add(sshDestinationHost(a));
    break;
  }
  return { hosts, options, error: null };
}
function curlDestinations(args) {
  const hosts = [];
  const addTarget = (raw) => {
    const s = raw.trim().replaceAll("{secret}", "X").replaceAll("{username}", "X");
    if (!s) return;
    if (/[{}*]/.test(s)) throw new Error(`curl URL \u4E0D\u652F\u6301\u901A\u914D\u7B26\uFF1A${JSON.stringify(raw)}`);
    let target;
    if (s.includes("://")) {
      const scheme = s.slice(0, s.indexOf("://")).toLowerCase();
      if (scheme !== "http" && scheme !== "https") throw new Error(`curl \u53EA\u5141\u8BB8 http/https \u76EE\u6807\uFF1A${JSON.stringify(raw)}`);
      target = s;
    } else {
      if (s.includes("[") && !s.startsWith("[")) throw new Error(`\u65E0\u6CD5\u8BC6\u522B curl \u76EE\u6807\uFF1A${JSON.stringify(raw)}`);
      target = "http://" + s;
    }
    let url;
    try {
      url = new URL(target);
    } catch {
      throw new Error(`\u65E0\u6CD5\u8BC6\u522B curl \u76EE\u6807\uFF1A${JSON.stringify(raw)}`);
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new Error(`curl \u53EA\u5141\u8BB8 http/https \u76EE\u6807\uFF1A${JSON.stringify(raw)}`);
    }
    const host = safeHostname(url.hostname);
    if (!hosts.includes(host)) hosts.push(host);
  };
  let i = 0;
  while (i < args.length) {
    const a = args[i];
    if (a === "--") {
      i++;
      while (i < args.length) {
        addTarget(args[i]);
        i++;
      }
      break;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const name = (eq >= 0 ? a.slice(0, eq) : a).toLowerCase();
      const hasEq = eq >= 0;
      const value = hasEq ? a.slice(eq + 1) : "";
      if (name === "--url") {
        if (hasEq) addTarget(value);
        else if (i + 1 < args.length) {
          i++;
          addTarget(args[i]);
        } else throw new Error("--url \u7F3A\u5C11\u503C");
        i++;
        continue;
      }
      if (CURL_VALUE_OPTIONS_LONG.has(name) && !hasEq) {
        i += 2;
        continue;
      }
      i++;
      continue;
    }
    if (a.startsWith("-") && a.length > 1) {
      const cluster = a.slice(1);
      i++;
      for (let j = 0; j < cluster.length; j++) {
        if (CURL_VALUE_OPTIONS_SHORT.has(cluster[j])) {
          if (j === cluster.length - 1) i++;
          break;
        }
      }
      continue;
    }
    addTarget(a);
    i++;
  }
  return [hosts, null];
}
function normHost(h) {
  let s = String(h ?? "").trim().toLowerCase();
  if (!s) return "";
  if (s.startsWith("[")) return s.includes("]") ? s.slice(1, s.indexOf("]")) : s.slice(1);
  if ((s.match(/:/g) || []).length === 1) s = s.split(":", 1)[0];
  return s;
}
function urlHost(url) {
  try {
    const u = new URL(String(url ?? "").trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return normHost(u.hostname) || null;
  } catch {
    return null;
  }
}
function cleanDbHost(value) {
  let s = String(value ?? "").trim();
  if (s.toLowerCase().startsWith("tcp:")) s = s.slice(4);
  s = s.split(",", 1)[0];
  if (s.includes("@")) s = s.slice(s.lastIndexOf("@") + 1);
  return normHost(s);
}
function dsnHosts(value) {
  const out = [];
  const text = String(value ?? "").trim();
  if (!text) return out;
  if (text.includes("://")) {
    try {
      const host = safeHostname(new URL(text).hostname);
      if (host) out.push(host);
    } catch {
    }
  }
  const re = /(?:^|\s)host\s*=\s*('(?:[^']|'')*'|"[^"]*"|\S+)/gi;
  let m;
  while (m = re.exec(text)) {
    const raw = m[1].replace(/^['"]|['"]$/g, "");
    for (const part of raw.split(",")) {
      try {
        const host = safeHostname(part.trim());
        if (host) out.push(host);
      } catch {
      }
    }
  }
  return out;
}
function extractDestinationsStrict(argv) {
  if (!argv || argv.length === 0) return [[], null];
  const prog = progKey(argv[0]);
  const args = argv.slice(1);
  const hosts = [];
  const add = (h) => {
    const n = normHost(h.split("@").pop() ?? "");
    if (n && !hosts.includes(n)) hosts.push(n);
  };
  if (prog === "curl") {
    try {
      return curlDestinations(args);
    } catch (e) {
      return [[], String(e?.message || e)];
    }
  }
  if (prog === "ssh") {
    const parsed = parseSshArgs(args);
    if (parsed.error) return [[], parsed.error];
    for (const h of parsed.hosts) add(h);
  } else if (prog === "mysql" || prog === "psql") {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if ((a === "-h" || a === "--host") && i + 1 < args.length) add(cleanDbHost(args[i + 1]));
      else if (a.startsWith("--host=")) add(cleanDbHost(a.slice(7)));
      else if (a.startsWith("-h") && a.length > 2) add(cleanDbHost(a.slice(2)));
    }
    for (const a of args) for (const host of dsnHosts(a)) add(host);
    if (!hosts.length) add("localhost");
  } else if (prog === "sqlcmd") {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === "-S" && i + 1 < args.length) add(cleanDbHost(args[i + 1]));
      else if (a.startsWith("-S") && a.length > 2) add(cleanDbHost(a.slice(2)));
    }
    if (!hosts.length) add("localhost");
  }
  return [hosts, null];
}
function validateArgv(cfg, argv) {
  const ex = cfg?.exec || {};
  const allowed = /* @__PURE__ */ new Set();
  for (const c of ex.allowed_commands || []) if (typeof c === "string" && c.trim()) allowed.add(progKey(c));
  if (!Array.isArray(argv) || argv.length === 0) return "argv \u4E0D\u80FD\u4E3A\u7A7A";
  const rawName = String(argv[0]).trim();
  if (!rawName || rawName.startsWith("-")) return "argv[0] \u5FC5\u987B\u662F\u547D\u4EE4\u540D";
  if (/[/\\:\x00]/.test(rawName)) return "argv[0] \u53EA\u80FD\u662F\u547D\u4EE4\u540D\uFF08\u5982 curl\uFF09\uFF0C\u4E0D\u5141\u8BB8\u5E26\u8DEF\u5F84/\u76D8\u7B26";
  const prog = progKey(rawName);
  if (!allowed.has(prog)) return `\u547D\u4EE4 ${JSON.stringify(prog)} \u4E0D\u5728\u767D\u540D\u5355 ${JSON.stringify([...allowed].sort())} \u5185\uFF08\u89E3\u91CA\u5668\u4E00\u5F8B\u7981\u6B62\uFF09`;
  const deniedFlags = new Set((Array.isArray(ex.denied_flags) ? ex.denied_flags : []).map(String));
  const deniedSubs = (Array.isArray(ex.denied_substrings) ? ex.denied_substrings : []).map((s) => String(s).toLowerCase());
  const deniedShort = /* @__PURE__ */ new Set();
  for (const f of deniedFlags) {
    if (f.length === 2 && f.startsWith("-") && !f.startsWith("--")) deniedShort.add(f[1]);
  }
  if (prog === "ssh") {
    const parsed = parseSshArgs(argv.slice(1));
    if (parsed.error) return parsed.error;
    for (const opt of parsed.options) {
      const hard = SSH_HARD_DENIED_OPTION_CHARS.get(opt.name);
      if (hard) return hard;
      if (opt.name === "o" && opt.value !== null) {
        for (const part of opt.value.split(/\r?\n/)) {
          const keyword = sshOptionKeyword(part);
          if (!keyword) return "ssh -o \u7F3A\u5C11\u914D\u7F6E\u9879\u540D\u79F0";
          if (!SSH_SAFE_OPTION_KEYWORDS.has(keyword)) {
            return `ssh \u914D\u7F6E\u9879 ${JSON.stringify(keyword)} \u4E0D\u5728\u5141\u8BB8\u5217\u8868\u5185\uFF08\u53EF\u80FD\u6539\u53D8\u76EE\u6807\u4E3B\u673A\u6216\u6267\u884C\u672C\u5730\u547D\u4EE4\uFF09`;
          }
        }
      }
    }
    for (const s of SSH_HARD_DENIED_SUBSTRINGS) if (!deniedSubs.includes(s)) deniedSubs.push(s);
  }
  for (const a of argv.slice(1)) {
    if (a.includes("\0")) return "\u53C2\u6570\u542B NUL";
    if (prog === "curl" && a.startsWith("--")) {
      const head = a.split("=", 1)[0].toLowerCase();
      if (CURL_HARD_DENIED_LONG.has(head) || head.startsWith("--proxy")) {
        return `curl \u9009\u9879 ${JSON.stringify(head)} \u88AB\u7981\u6B62\uFF08\u4F1A\u6539\u53D8\u76EE\u6807\u4E3B\u673A\u6216\u8DDF\u968F\u91CD\u5B9A\u5411\uFF09`;
      }
    }
    if (prog === "curl" && a.startsWith("-") && !a.startsWith("--") && a.length > 1) {
      const hardShorts = /* @__PURE__ */ new Set([...CURL_HARD_DENIED_SHORT, ...deniedShort]);
      const hit = [...new Set(curlShortOptionChars(a.slice(1)).filter((ch) => hardShorts.has(ch)))].sort();
      if (hit.length) return `curl \u53C2\u6570 ${JSON.stringify(a)} \u542B\u88AB\u7981\u6B62\u7684\u77ED\u9009\u9879 ${JSON.stringify(hit)}\uFF08\u4EE3\u7406/\u8DDF\u968F\u91CD\u5B9A\u5411\uFF09`;
    }
    if (prog === "mysql" || prog === "psql") {
      if (a.startsWith("--")) {
        const head = a.split("=", 1)[0].toLowerCase();
        if (prog === "mysql" && (head.startsWith("--defaults-") || head === "--login-path" || head === "--protocol")) {
          return `mysql \u9009\u9879 ${JSON.stringify(head)} \u88AB\u7981\u6B62\uFF08\u53EF\u80FD\u4ECE\u914D\u7F6E\u6587\u4EF6/\u767B\u5F55\u8DEF\u5F84\u6539\u76EE\u6807\uFF09`;
        }
        if (prog === "psql" && head === "--service") return "psql \u7684 --service \u9009\u9879\u88AB\u7981\u6B62\uFF08\u53EF\u80FD\u4ECE\u670D\u52A1\u6587\u4EF6\u6539\u76EE\u6807\uFF09";
      }
    }
    if (deniedFlags.has(a)) return `\u53C2\u6570 ${JSON.stringify(a)} \u88AB\u7981\u6B62\uFF08\u4F1A\u56DE\u663E\u51ED\u636E\uFF09`;
    if (a.startsWith("-") && a.includes("=")) {
      const head = a.split("=", 1)[0];
      if (deniedFlags.has(head)) return `\u53C2\u6570 ${JSON.stringify(head)} \u88AB\u7981\u6B62\uFF08\u4F1A\u56DE\u663E\u51ED\u636E\uFF09`;
    }
    if (a.startsWith("-") && !a.startsWith("--") && a.length > 2) {
      const chars = prog === "curl" ? curlShortOptionChars(a.slice(1)) : a.slice(1).split("");
      const hit = [...new Set(chars.filter((ch) => deniedShort.has(ch)))].sort();
      if (hit.length) return `\u53C2\u6570 ${JSON.stringify(a)} \u542B\u88AB\u7981\u6B62\u7684\u77ED\u9009\u9879 ${JSON.stringify(hit)}\uFF08\u4F1A\u56DE\u663E\u51ED\u636E\uFF09`;
    }
    const low = a.toLowerCase();
    for (const s of deniedSubs) if (low.includes(s)) return `\u53C2\u6570\u542B\u88AB\u7981\u6B62\u7684\u7247\u6BB5 ${JSON.stringify(s)}`;
  }
  return null;
}

// src/shared/state.ts
import fs3 from "node:fs";
import os from "node:os";
import path3 from "node:path";
import { fileURLToPath } from "node:url";
function expandVars(input) {
  let out = input;
  if (out === "~" || out.startsWith("~/") || out.startsWith("~\\")) {
    out = path3.join(os.homedir(), out.slice(1));
  }
  out = out.replace(/%([^%]+)%/g, (_m, name) => process.env[name] ?? `${name}`);
  out = out.replace(/\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_m, braced, bare) => {
    const name = String(braced ?? bare);
    return process.env[name] ?? "";
  });
  return out;
}
function resolveStateDir(explicit) {
  const picked = explicit || process.env.KP_STATE_DIR;
  if (picked) return path3.resolve(expandVars(picked));
  const base = process.env.LOCALAPPDATA || os.homedir();
  return path3.join(base, "kp-broker");
}
function configRoot(raw, configPath) {
  const base = path3.dirname(path3.resolve(configPath));
  const pathsRoot = raw && typeof raw.paths_root === "string" ? raw.paths_root.trim() : "";
  if (pathsRoot) return path3.resolve(base, expandVars(pathsRoot));
  if (process.env.KP_WORKSPACE_ROOT) return path3.resolve(expandVars(process.env.KP_WORKSPACE_ROOT));
  return base;
}
function configPathValue(raw, key, configPath) {
  const value = raw && raw[key];
  if (typeof value !== "string" || !value.trim()) return null;
  const expanded = expandVars(value);
  const absolute = path3.isAbsolute(expanded) || /^[A-Za-z]:[\\/]/.test(expanded);
  return absolute ? expanded : path3.resolve(configRoot(raw, configPath), expanded);
}
function isPathLike(value) {
  if (typeof value !== "string") return false;
  const s = value.trim();
  if (!s) return false;
  return /[\\/]/.test(s) || /^~/.test(s) || /^[%$]/.test(s) || /^[A-Za-z]:/.test(s);
}
function defaultBrokerConfig() {
  return {
    host: "127.0.0.1",
    port: 18765,
    database: "~/.kp-bridge/vault.kdbx",
    keepassxc_cli: "keepassxc-cli",
    index_file: "~/.kp-bridge/index.md",
    ssh: { ssh_add: "ssh-add", ssh: "ssh", lifetime_sec: 0 },
    command_overrides: {},
    write: { enabled: true },
    exec: {
      allowed_commands: ["curl", "ssh", "mysql", "psql", "sqlcmd"],
      denied_flags: [
        "-v",
        "--verbose",
        "--trace",
        "--trace-ascii",
        "--trace-config",
        "-K",
        "--config",
        "--libcurl",
        "-E",
        "--dump-header",
        "-L",
        "--location",
        "--location-trusted",
        "-x",
        "--proxy",
        "--connect-to",
        "--resolve"
      ],
      denied_substrings: [
        "ProxyCommand",
        "LocalCommand",
        "PermitLocalCommand",
        "KnownHostsCommand",
        "IdentityAgent"
      ],
      timeout_sec: 60
    },
    security: {
      idle_lock_minutes: 30,
      // "standard": idle / lock-screen / resume auto-lock as configured below.
      // "dsh_session": unlocked until manual lock, vault switch, or DSH exits
      // (the broker's lifetime is owned by the DSH host process).
      lock_mode: "standard",
      auto_unlock: true,
      require_hello: false,
      lock_on_lock_screen: true,
      lock_on_resume: true,
      unlock_max_attempts: 5,
      unlock_lockout_sec: 60,
      // Internal integration endpoint POST /secret (loopback + bearer token +
      // unlocked vault). Set false to disable password release to trusted
      // local consumers such as jdbc-mcp-guard; the six model tools never
      // return passwords either way. Release is additionally limited to the
      // exact entry names/paths listed in secret_release_entries (empty list
      // = deny every entry: explicit per-entry opt-in).
      allow_secret_release: true,
      secret_release_entries: []
    },
    policy: {
      host_enforcement: "enforce",
      approve_unknown_hosts: true,
      approval_mode: "dsh",
      approval_timeout_sec: 45,
      entry_hosts: {},
      default_allow_hosts: []
    },
    http: { timeout_sec: 60, max_response_bytes: 2e6 }
  };
}
function safeWriteJson(file, data, mode = 384) {
  fs3.mkdirSync(path3.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs3.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { encoding: "utf8", mode });
  try {
    fs3.renameSync(tmp, file);
  } catch (e) {
    try {
      fs3.unlinkSync(tmp);
    } catch {
    }
    throw e;
  }
}
function resolveConfig(options = {}) {
  const stateDir = resolveStateDir(options.stateDir);
  const explicit = options.explicitConfig || process.env.KP_BROKER_CONFIG;
  let configPath;
  let migrated = false;
  let created = false;
  if (explicit) {
    configPath = path3.resolve(expandVars(explicit));
    if (!fs3.existsSync(configPath)) throw new Error(`\u914D\u7F6E\u6587\u4EF6\u4E0D\u5B58\u5728\uFF1A${configPath}`);
  } else {
    configPath = path3.join(stateDir, "config.json");
    if (!fs3.existsSync(configPath)) {
      const legacyCandidates = [];
      if (options.packageRoot) {
        legacyCandidates.push(path3.join(options.packageRoot, "broker", "config.json"));
        legacyCandidates.push(...discoverLegacyPackageConfigs(options.packageRoot));
      }
      for (const dir of options.legacyDirs || []) {
        if (typeof dir === "string" && dir.trim()) {
          legacyCandidates.push(path3.join(path3.resolve(expandVars(dir.trim())), "config.json"));
        }
      }
      if (process.env.KP_BROKER_DIR) legacyCandidates.push(path3.join(expandVars(process.env.KP_BROKER_DIR), "config.json"));
      const legacy = legacyCandidates.find((p) => {
        try {
          return fs3.statSync(p).isFile();
        } catch {
          return false;
        }
      });
      if (legacy) {
        fs3.mkdirSync(stateDir, { recursive: true });
        migrateLegacyConfigFile(legacy, configPath);
        migrated = true;
      } else {
        safeWriteJson(configPath, defaultBrokerConfig());
        created = true;
      }
    }
  }
  return { configPath, stateDir, migrated, created };
}
function discoverLegacyPackageConfigs(packageRoot) {
  const found = [];
  const seen = /* @__PURE__ */ new Set();
  const consider = (file) => {
    const abs = path3.resolve(file);
    if (seen.has(abs)) return;
    seen.add(abs);
    try {
      const st = fs3.statSync(abs);
      if (st.isFile()) found.push({ file: abs, mtime: st.mtimeMs });
    } catch {
    }
  };
  const scanPnpm = (pnpmDir) => {
    try {
      for (const name of fs3.readdirSync(pnpmDir)) {
        if (!/^dsh-credential-bridge@/i.test(name)) continue;
        consider(path3.join(pnpmDir, name, "node_modules", "dsh-credential-bridge", "broker", "config.json"));
      }
    } catch {
    }
  };
  let dir = path3.resolve(packageRoot);
  for (let depth = 0; depth < 8; depth++) {
    if (path3.basename(dir) === ".pnpm") scanPnpm(dir);
    try {
      const nm = path3.join(dir, "node_modules");
      consider(path3.join(nm, "dsh-credential-bridge", "broker", "config.json"));
      const pnpmDir = path3.join(nm, ".pnpm");
      if (fs3.existsSync(pnpmDir)) scanPnpm(pnpmDir);
    } catch {
    }
    const parent = path3.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return found.sort((a, b) => b.mtime - a.mtime).map((x) => x.file);
}
function migrateLegacyConfigFile(legacyFile, targetFile) {
  let raw;
  try {
    raw = JSON.parse(fs3.readFileSync(legacyFile, "utf8"));
  } catch {
    fs3.copyFileSync(legacyFile, targetFile);
    try {
      fs3.chmodSync(targetFile, 384);
    } catch {
    }
    return;
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    safeWriteJson(targetFile, raw);
    return;
  }
  for (const key of ["database", "index_file"]) {
    const resolved = configPathValue(raw, key, legacyFile);
    if (resolved) raw[key] = resolved;
  }
  const cli = raw.keepassxc_cli;
  if (typeof cli === "string" && isPathLike(cli)) {
    const resolved = configPathValue(raw, "keepassxc_cli", legacyFile);
    if (resolved) raw.keepassxc_cli = resolved;
  }
  delete raw.paths_root;
  safeWriteJson(targetFile, raw);
  try {
    fs3.chmodSync(targetFile, 384);
  } catch {
  }
}
function atomicWriteConfig(file, data) {
  try {
    if (fs3.existsSync(file)) fs3.copyFileSync(file, `${file}.bak`);
  } catch {
  }
  safeWriteJson(file, data);
}
function normalizeVaultPath(raw, baseDir) {
  const input = String(raw ?? "").trim();
  if (!input) throw new Error("\u8BF7\u586B\u5199\u51ED\u8BC1\u5E93\u6587\u4EF6\u8DEF\u5F84");
  const expanded = expandVars(input);
  let abs;
  if (!path3.isAbsolute(expanded)) {
    if (!baseDir) throw new Error("\u51ED\u8BC1\u5E93\u8BF7\u586B\u5199\u7EDD\u5BF9\u8DEF\u5F84\uFF08\u4F8B\u5982 E:\\\u4FDD\u9669\u7BB1\\\u5BC6\u7801.kdbx\uFF09");
    abs = path3.resolve(baseDir, expanded);
  } else {
    abs = path3.resolve(expanded);
  }
  return abs;
}
function validateVaultPath(raw, baseDir) {
  const abs = normalizeVaultPath(raw, baseDir);
  const ext = path3.extname(abs).toLowerCase();
  if (ext !== ".kdbx" && ext !== ".kdb4") {
    throw new Error("\u8BF7\u9009\u62E9 KeePassXC \u51ED\u8BC1\u5E93\u6587\u4EF6\uFF08.kdbx / .kdb4\uFF09");
  }
  let st;
  try {
    st = fs3.statSync(abs);
  } catch {
    throw new Error(`\u627E\u4E0D\u5230\u51ED\u8BC1\u5E93\u6587\u4EF6\uFF1A${abs}`);
  }
  if (!st.isFile()) throw new Error(`\u4E0D\u662F\u6587\u4EF6\uFF1A${abs}`);
  if (st.size <= 0) throw new Error(`\u51ED\u8BC1\u5E93\u6587\u4EF6\u4E3A\u7A7A\uFF1A${abs}`);
  return abs;
}
function dpapiEntropy(dbPath) {
  const abs = path3.resolve(dbPath);
  const norm = process.platform === "win32" ? abs.toLowerCase() : abs;
  return Buffer.from("kp-broker:" + norm, "utf8");
}
function nodePackageRoot(importMetaUrl) {
  return path3.resolve(path3.dirname(fileURLToPath(importMetaUrl)), "..");
}

// src/broker/vault.ts
import crypto2 from "node:crypto";
import fs4 from "node:fs";
import os2 from "node:os";
import path4 from "node:path";

// src/broker/proc.ts
import { spawn } from "node:child_process";
function runProcess(exe, args, opts = {}) {
  return new Promise((resolve) => {
    if (opts.signal?.aborted) {
      resolve({ rc: 130, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), aborted: true, error: "aborted" });
      return;
    }
    let child2;
    try {
      child2 = spawn(exe, args, {
        cwd: opts.cwd,
        env: opts.env ?? process.env,
        windowsHide: true,
        // POSIX: own process group so cancellation can kill descendants too.
        detached: process.platform !== "win32",
        stdio: ["pipe", "pipe", "pipe"]
      });
    } catch (e) {
      resolve({ rc: 127, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), notFound: true, error: String(e?.message || e) });
      return;
    }
    const out = [];
    const err = [];
    const limit = opts.maxBuffer ?? 64 * 1024 * 1024;
    let total = 0;
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let timer;
    let killFallback;
    let directKill;
    const finish = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(killFallback);
      clearTimeout(directKill);
      opts.signal?.removeEventListener("abort", onAbort);
      resolve(r);
    };
    const killTree = () => {
      if (!child2.pid) {
        try {
          child2.kill();
        } catch {
        }
        return;
      }
      if (process.platform === "win32") {
        const pid = child2.pid;
        try {
          const killer = spawn("taskkill", ["/pid", String(pid), "/T", "/F"], {
            windowsHide: true,
            stdio: "ignore"
          });
          killer.on("error", () => {
          });
          killer.unref();
        } catch {
        }
        directKill = setTimeout(() => {
          try {
            child2.kill();
          } catch {
          }
        }, 250);
        directKill.unref?.();
        return;
      }
      const signalGroup = (signal) => {
        try {
          process.kill(-child2.pid, signal);
        } catch {
          try {
            child2.kill(signal);
          } catch {
          }
        }
      };
      signalGroup("SIGTERM");
      const hardKill = setTimeout(() => {
        if (!settled) signalGroup("SIGKILL");
      }, 500);
      hardKill.unref?.();
    };
    const armKillFallback = (result) => {
      if (killFallback) return;
      killFallback = setTimeout(() => finish(result()), 3e3);
      killFallback.unref?.();
    };
    function onAbort() {
      if (settled || aborted) return;
      aborted = true;
      killTree();
      armKillFallback(() => ({
        rc: 130,
        stdout: Buffer.concat(out),
        stderr: Buffer.concat(err),
        aborted: true,
        error: "aborted"
      }));
    }
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    if (opts.signal?.aborted) {
      onAbort();
    }
    timer = setTimeout(() => {
      timedOut = true;
      killTree();
      armKillFallback(() => ({
        rc: 124,
        stdout: Buffer.concat(out),
        stderr: Buffer.concat(err),
        timedOut: true,
        error: "timeout"
      }));
    }, opts.timeoutMs ?? 6e4);
    child2.stdout.on("data", (d) => {
      total += d.length;
      if (total <= limit) out.push(d);
    });
    child2.stderr.on("data", (d) => {
      total += d.length;
      if (total <= limit) err.push(d);
    });
    child2.stdin.on("error", () => {
    });
    child2.on("error", (e) => {
      const notFound = e?.code === "ENOENT";
      finish({
        rc: notFound ? 127 : 126,
        stdout: Buffer.concat(out),
        stderr: Buffer.concat(err),
        notFound,
        error: String(e?.message || e)
      });
    });
    child2.on("close", (code) => {
      if (aborted) {
        finish({ rc: 130, stdout: Buffer.concat(out), stderr: Buffer.concat(err), aborted: true, error: "aborted" });
      } else if (timedOut) {
        finish({ rc: 124, stdout: Buffer.concat(out), stderr: Buffer.concat(err), timedOut: true, error: "timeout" });
      } else {
        finish({ rc: code ?? 1, stdout: Buffer.concat(out), stderr: Buffer.concat(err) });
      }
    });
    if (opts.input !== void 0) child2.stdin.end(opts.input);
    else child2.stdin.end();
  });
}

// src/broker/vault.ts
var AsyncLock = class {
  tail = Promise.resolve();
  async run(fn) {
    let release;
    const prev = this.tail;
    this.tail = new Promise((r) => {
      release = r;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
};
var NO_WINDOW = process.platform === "win32" ? 134217728 : 0;
function whichCommand(prog) {
  const dirs = (process.env.PATH || "").split(path4.delimiter).map((d) => d.trim().replace(/^"|"$/g, "")).filter(Boolean);
  const exts = process.platform === "win32" ? (process.env.PATHEXT || ".COM;.EXE;.BAT;.CMD").split(";").filter((e) => /^\.(exe|com)$/i.test(e)) : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const cand = path4.join(dir, prog + ext);
      try {
        if (fs4.statSync(cand).isFile()) return cand;
      } catch {
      }
    }
  }
  return null;
}
var Vault = class {
  cli;
  db;
  unlockArgs;
  pw;
  sshCfg;
  overrides;
  allowedCommands;
  locked;
  unlockedAtSec;
  cache = null;
  cacheAt = 0;
  lockEpoch = 0;
  activeControllers = /* @__PURE__ */ new Set();
  mutex = new AsyncLock();
  constructor(cfg, unlockArgs, masterPw) {
    this.cli = String(cfg.keepassxc_cli || "keepassxc-cli");
    this.db = String(cfg.database || "");
    this.unlockArgs = [...unlockArgs];
    this.pw = masterPw;
    this.sshCfg = cfg.ssh || {};
    this.overrides = cfg.command_overrides || {};
    this.allowedCommands = Array.isArray(cfg.exec?.allowed_commands) ? cfg.exec.allowed_commands : [];
    this.locked = masterPw === null && !this.unlockArgs.includes("--no-password");
    this.unlockedAtSec = this.locked ? 0 : Date.now() / 1e3;
  }
  isLocked() {
    return this.locked;
  }
  get unlockedAt() {
    return this.unlockedAtSec;
  }
  /** Monotonic generation: increments on every lock, never reused across unlocks. */
  get epoch() {
    return this.lockEpoch;
  }
  /** Track an auxiliary operation (e.g. broker-side HTTP) that must abort on lock. */
  beginOperation() {
    const controller = new AbortController();
    this.activeControllers.add(controller);
    return controller;
  }
  endOperation(controller) {
    this.activeControllers.delete(controller);
  }
  /** Clear the in-memory master password and cache. Key-file vaults cannot be locked. */
  lock() {
    if (this.unlockArgs.includes("--no-password")) return false;
    this.revokeOperations();
    this.pw = null;
    this.locked = true;
    this.unlockedAtSec = 0;
    return true;
  }
  /** Invalidate authority and abort in-flight work; used on vault switch even for key-file vaults. */
  cancelOperations() {
    this.revokeOperations();
  }
  revokeOperations() {
    this.lockEpoch++;
    for (const controller of [...this.activeControllers]) {
      try {
        controller.abort();
      } catch {
      }
    }
    this.activeControllers.clear();
    this.cache = null;
    this.cacheAt = 0;
  }
  async doUnlock(master, forceVerify = false) {
    return await this.mutex.run(async () => {
      if (!master) throw new ValidationError("\u4E3B\u5BC6\u7801\u4E3A\u7A7A");
      if (!this.locked && !forceVerify) {
        if (!this.unlockedAtSec) this.unlockedAtSec = Date.now() / 1e3;
        return;
      }
      const old = { pw: this.pw, locked: this.locked, unlockedAt: this.unlockedAtSec };
      const epoch = this.lockEpoch;
      this.pw = master;
      this.locked = false;
      this.cache = null;
      this.cacheAt = 0;
      try {
        await this.listingLocked(false, 0);
      } catch (e) {
        if (this.lockEpoch === epoch) {
          this.pw = old.pw;
          this.locked = old.locked;
          this.unlockedAtSec = old.unlockedAt;
        } else {
          this.pw = null;
          this.locked = true;
          this.unlockedAtSec = 0;
        }
        this.cache = null;
        this.cacheAt = 0;
        throw e;
      }
      if (this.lockEpoch !== epoch || this.locked) {
        this.pw = null;
        this.locked = true;
        this.unlockedAtSec = 0;
        this.cache = null;
        this.cacheAt = 0;
        throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
      }
      this.unlockedAtSec = Date.now() / 1e3;
    });
  }
  cliStdin(extra) {
    const parts = [];
    if (this.pw) parts.push(this.pw);
    if (extra) parts.push(...extra);
    if (!parts.length) return void 0;
    return Buffer.from(parts.join("\n") + "\n", "utf8");
  }
  async runCli(args, timeoutSec = 60, extraStdin, signal) {
    if (this.locked) throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
    const epoch = this.lockEpoch;
    const controller = new AbortController();
    this.activeControllers.add(controller);
    const forwardAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener("abort", forwardAbort, { once: true });
    }
    try {
      const r = await runProcess(this.cli, args, {
        input: this.cliStdin(extraStdin),
        timeoutMs: Math.max(1, timeoutSec) * 1e3,
        maxBuffer: 64 * 1024 * 1024,
        signal: controller.signal
      });
      if (r.aborted || this.locked || this.lockEpoch !== epoch) {
        if (signal?.aborted) throw new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88");
        throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
      }
      if (r.notFound) {
        return { rc: 127, out: "", err: `keepassxc-cli \u4E0D\u5B58\u5728\u6216\u65E0\u6CD5\u6267\u884C\uFF1A${this.cli}` };
      }
      if (r.timedOut) return { rc: 124, out: decodeBuffer(r.stdout), err: `keepassxc-cli \u6267\u884C\u8D85\u65F6\uFF08${timeoutSec}s\uFF09` };
      return { rc: r.rc, out: decodeBuffer(r.stdout), err: decodeBuffer(r.stderr) };
    } finally {
      signal?.removeEventListener("abort", forwardAbort);
      this.activeControllers.delete(controller);
    }
  }
  /**
   * Run a non-vault child process (ssh-add, ssh-agent queries, icacls) under
   * the same lock epoch and abort tracking as keepassxc-cli.
   */
  async runTracked(exe, args, opts = {}) {
    if (this.locked) throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
    const epoch = this.lockEpoch;
    const controller = new AbortController();
    this.activeControllers.add(controller);
    const forwardAbort = () => controller.abort();
    if (opts.signal) {
      if (opts.signal.aborted) controller.abort();
      else opts.signal.addEventListener("abort", forwardAbort, { once: true });
    }
    try {
      const r = await runProcess(exe, args, {
        timeoutMs: opts.timeoutMs,
        input: opts.input,
        signal: controller.signal
      });
      if (opts.signal?.aborted) throw new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88");
      if (r.aborted || this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
      return r;
    } finally {
      opts.signal?.removeEventListener("abort", forwardAbort);
      this.activeControllers.delete(controller);
    }
  }
  async paths() {
    return await this.mutex.run(async () => {
      const { rc, out, err } = await this.runCli(["ls", "-R", ...this.unlockArgs, this.db]);
      if (rc !== 0) throw new Error(err.trim() || `ls \u5931\u8D25 rc=${rc}`);
      return parseLs(out);
    });
  }
  async fields(itemPath, wantNotes = false) {
    return await this.mutex.run(async () => {
      const attrs = ["-a", "Title", "-a", "UserName", "-a", "URL"];
      if (wantNotes) attrs.push("-a", "Notes");
      const { rc, out } = await this.runCli(["show", "-q", ...attrs, ...this.unlockArgs, this.db, itemPath]);
      if (rc !== 0) return null;
      const lines = out.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
      const rec = {
        path: itemPath,
        title: lines[0] ?? "",
        username: lines[1] ?? "",
        url: lines[2] ?? ""
      };
      if (wantNotes) rec.notes = lines.slice(3).join("\n").replace(/\n+$/, "");
      return rec;
    });
  }
  async listingLocked(wantNotes, ttl) {
    if (this.locked) throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
    const epoch = this.lockEpoch;
    const now = Date.now() / 1e3;
    if (this.cache !== null && now - this.cacheAt < ttl) {
      const cachedHasNotes = this.cache.some((r) => "notes" in r);
      if (wantNotes) {
        if (cachedHasNotes) return this.cache;
      } else {
        if (!cachedHasNotes) return this.cache;
        return this.cache.map(({ notes: _n, ...rest }) => rest);
      }
    }
    const { rc, out, err } = await this.runCli(["export", "-q", "-f", "xml", ...this.unlockArgs, this.db], 60);
    if (rc !== 0) throw new Error(err.trim() || `export \u5931\u8D25 rc=${rc}`);
    if (this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
    const items = parseExportXml(out);
    if (wantNotes) {
      this.cache = items.map((it) => ({ ...it }));
      this.cacheAt = now;
      return this.cache;
    }
    const stripped = items.map(({ notes: _n, ...rest }) => rest);
    this.cache = stripped;
    this.cacheAt = now;
    return stripped;
  }
  /**
   * Whole-vault metadata via one `export -f xml` (one Argon2 unlock, not N).
   * Passwords are dropped by the parser; notes are only included when asked.
   */
  async listing(wantNotes = false, ttl = 300) {
    return await this.mutex.run(() => this.listingLocked(wantNotes, ttl));
  }
  /** Plaintext secret — only ever called by runWithSecret / broker HTTP auth. */
  async secret(itemPath, signal) {
    return await this.mutex.run(async () => {
      if (this.locked) throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
      const epoch = this.lockEpoch;
      const { rc, out, err } = await this.runCli(
        ["show", "-q", "-s", "-a", "Password", ...this.unlockArgs, this.db, itemPath],
        60,
        void 0,
        signal
      );
      if (signal?.aborted) throw new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88");
      if (this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
      if (rc !== 0) throw new NotFoundError(err.trim() || `\u53D6\u503C\u5931\u8D25 rc=${rc}`);
      return out.replace(/[\r\n]+$/, "");
    });
  }
  resolveExecutable(rawName) {
    const prog = progKey(rawName);
    const override = this.overrides[prog];
    if (typeof override === "string" && override.trim()) return override.trim();
    for (const item of this.allowedCommands) {
      if (typeof item === "string" && (item.includes("/") || item.includes("\\"))) {
        if (progKey(item) === prog) return item;
      }
    }
    return whichCommand(prog) || prog;
  }
  async findItem(entry, ttl = 300) {
    const items = await this.listing(false, ttl);
    return items.find((r) => r.path === entry) ?? items.find((r) => r.title === entry) ?? null;
  }
  async totp(entry) {
    if (!entry || entry.startsWith("-")) throw new ValidationError("entry \u975E\u6CD5");
    return await this.mutex.run(async () => {
      const { rc, out, err } = await this.runCli(["show", "-q", "-t", ...this.unlockArgs, this.db, entry]);
      if (rc !== 0) {
        let msg = err.trim() || `\u8BFB\u53D6 TOTP \u5931\u8D25 rc=${rc}`;
        if (!/totp/i.test(msg)) msg += "\uFF08TOTP\uFF09";
        throw new NotFoundError(msg);
      }
      let code = "";
      for (const line of out.replace(/\r/g, "\n").split("\n")) {
        const s = line.trim();
        if (/^\d{6,8}$/.test(s)) {
          code = s;
          break;
        }
      }
      if (!code) throw new Error("\u65E0\u6CD5\u89E3\u6790\u8BE5\u6761\u76EE\u7684 TOTP\uFF08KeePassXC \u6CA1\u6709\u8FD4\u56DE\u6570\u5B57\u9A8C\u8BC1\u7801\uFF09");
      const period = 30;
      const remaining = period - Math.floor(Date.now() / 1e3) % period;
      return { code, period, remaining };
    });
  }
  async runWithSecret(entry, argv, useStdin = false, timeoutSec = 60, signal) {
    const epoch = this.lockEpoch;
    const secret = await this.secret(entry, signal);
    if (signal?.aborted) throw new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88");
    if (this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
    if (!argv.length) throw new ValidationError("argv \u4E0D\u80FD\u4E3A\u7A7A");
    const exe = this.resolveExecutable(argv[0]);
    const realArgv = [exe, ...argv.slice(1).map((a) => a.replaceAll("{secret}", secret))];
    const sensitive = [secret];
    for (const a of realArgv) {
      if (a !== secret && a.includes(secret)) sensitive.push(Buffer.from(a, "utf8").toString("base64"));
    }
    const controller = new AbortController();
    this.activeControllers.add(controller);
    const forwardAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener("abort", forwardAbort, { once: true });
    }
    try {
      if (signal?.aborted) throw new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88");
      if (this.locked || this.lockEpoch !== epoch) throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A");
      const r = await runProcess(realArgv[0], realArgv.slice(1), {
        input: useStdin ? Buffer.from(secret + "\n", "utf8") : void 0,
        timeoutMs: Math.max(1, timeoutSec) * 1e3,
        signal: controller.signal
      });
      if (r.aborted || this.locked || this.lockEpoch !== epoch) {
        if (signal?.aborted) throw new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88");
        throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A\uFF0C\u547D\u4EE4\u5DF2\u53D6\u6D88");
      }
      if (r.notFound) return { rc: 127, stdout: "", stderr: `\u547D\u4EE4\u4E0D\u5B58\u5728: ${argv[0]}`, sensitive };
      if (r.timedOut) return { rc: 124, stdout: decodeBuffer(r.stdout), stderr: `\u6267\u884C\u8D85\u65F6\uFF08${timeoutSec}s\uFF09`, sensitive };
      if (r.rc === 126 && r.error) return { rc: 126, stdout: "", stderr: `\u65E0\u6CD5\u6267\u884C: ${r.error}`, sensitive };
      return { rc: r.rc, stdout: decodeBuffer(r.stdout), stderr: decodeBuffer(r.stderr), sensitive };
    } finally {
      signal?.removeEventListener("abort", forwardAbort);
      this.activeControllers.delete(controller);
    }
  }
  entryCount() {
    return this.cache !== null ? this.cache.length : null;
  }
  invalidate() {
    this.cache = null;
    this.cacheAt = 0;
  }
  // ------------------------------------------------------------ write API
  async mkdir(groupRaw) {
    const group = String(groupRaw || "").trim().replace(/^\/+|\/+$/g, "");
    if (!group) throw new ValidationError("group \u4E0D\u80FD\u4E3A\u7A7A");
    return await this.mutex.run(async () => {
      const { rc, err } = await this.runCli(["mkdir", "-q", ...this.unlockArgs, this.db, group]);
      const low = err.toLowerCase();
      const exists = err.includes("\u5B58\u5728") || low.includes("already exists");
      if (rc !== 0 && !exists) throw new Error(err.trim() || `mkdir \u5931\u8D25 rc=${rc}`);
      this.invalidate();
      return { group, created: rc === 0, already_existed: exists };
    });
  }
  async addEntry(input) {
    const title = String(input.title || "").trim();
    if (!title) throw new ValidationError("title \u4E0D\u80FD\u4E3A\u7A7A");
    const group = String(input.group || "").replace(/^\/+|\/+$/g, "");
    const itemPath = group ? `${group}/${title}` : title;
    if (itemPath.startsWith("-")) throw new ValidationError("path \u975E\u6CD5");
    return await this.mutex.run(async () => {
      const args = ["add", "-q"];
      const password = input.password ?? null;
      if (password !== null) args.push("-p");
      if (input.username) args.push("-u", String(input.username));
      if (input.url) args.push("--url", String(input.url));
      if (input.notes) args.push("--notes", String(input.notes));
      args.push(...this.unlockArgs, this.db, itemPath);
      const { rc, err } = await this.runCli(args, 60, password !== null ? [password, password] : void 0);
      if (rc !== 0) throw new Error(err.trim() || `add \u5931\u8D25 rc=${rc}`);
      this.invalidate();
      return { path: itemPath };
    });
  }
  async editEntry(entry, fields) {
    if (!entry || entry.startsWith("-")) throw new ValidationError("entry \u975E\u6CD5");
    return await this.mutex.run(async () => {
      const args = ["edit", "-q"];
      if (fields.title !== void 0) args.push("--title", fields.title);
      if (fields.username !== void 0) args.push("-u", fields.username);
      if (fields.url !== void 0) args.push("--url", fields.url);
      if (fields.notes !== void 0) args.push("--notes", fields.notes);
      if (fields.password !== void 0) args.push("-p");
      args.push(...this.unlockArgs, this.db, entry);
      const { rc, err } = await this.runCli(
        args,
        60,
        fields.password !== void 0 ? [fields.password, fields.password] : void 0
      );
      if (rc !== 0) throw new Error(err.trim() || `edit \u5931\u8D25 rc=${rc}`);
      this.invalidate();
      return { entry, title: fields.title ?? null };
    });
  }
  async attach(entry, src, name) {
    if (!entry || entry.startsWith("-")) throw new ValidationError("entry \u975E\u6CD5");
    let st;
    try {
      st = fs4.statSync(src);
    } catch {
      throw new NotFoundError(`\u6587\u4EF6\u4E0D\u5B58\u5728: ${src}`);
    }
    if (!st.isFile()) throw new NotFoundError(`\u6587\u4EF6\u4E0D\u5B58\u5728: ${src}`);
    const att = String(name || path4.basename(src)).trim();
    return await this.mutex.run(async () => {
      const { rc, err } = await this.runCli(["attachment-import", "-q", "-f", ...this.unlockArgs, this.db, entry, att, src]);
      if (rc !== 0) throw new Error(err.trim() || `\u5BFC\u5165\u9644\u4EF6\u5931\u8D25 rc=${rc}`);
      this.invalidate();
      return { entry, attachment: att, bytes: st.size };
    });
  }
  async attachments(entry) {
    return await this.mutex.run(async () => {
      const { rc, out, err } = await this.runCli(["show", "-q", "--show-attachments", ...this.unlockArgs, this.db, entry]);
      if (rc !== 0) throw new NotFoundError(err.trim() || `\u8BFB\u53D6\u6761\u76EE\u5931\u8D25 rc=${rc}`);
      return parseAttachments(out);
    });
  }
  sshAddExe() {
    return this.sshCfg.ssh_add || "ssh-add";
  }
  async sshList(signal) {
    const r = await this.runTracked(this.sshAddExe(), ["-l"], { timeoutMs: 3e4, signal });
    const out = decodeBuffer(r.stdout);
    const err = decodeBuffer(r.stderr);
    const keys = [];
    for (const line of out.replace(/\r\n/g, "\n").split("\n")) {
      if (/^\s*\d+\s+(SHA256|MD5):\S+/.test(line)) keys.push(line.trim());
    }
    return { count: keys.length, keys, note: keys.length ? "" : err.trim() || "agent \u91CC\u6CA1\u6709\u94A5\u5319" };
  }
  async sshClear(signal) {
    const r = await this.runTracked(this.sshAddExe(), ["-D"], { timeoutMs: 3e4, signal });
    return { rc: r.rc, stdout: decodeBuffer(r.stdout).trim(), stderr: decodeBuffer(r.stderr).trim() };
  }
  async sshLoad(entry, attachment, signal) {
    const startEpoch = this.lockEpoch;
    const ensureLive = () => {
      if (this.locked || this.lockEpoch !== startEpoch) {
        throw new VaultLockedError("\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A\u6216\u5DF2\u6362\u5E93\uFF0CSSH \u8F7D\u5165\u5DF2\u53D6\u6D88");
      }
    };
    const items = await this.attachments(entry);
    ensureLive();
    if (!items.length) throw new NotFoundError("\u8BE5\u6761\u76EE\u6CA1\u6709\u9644\u4EF6\uFF08\u79C1\u94A5\u8981\u4F5C\u4E3A\u9644\u4EF6\u5B58\u8FDB kdbx\uFF09");
    const names = items.map((a) => a.name);
    let name;
    if (attachment) {
      if (!names.includes(attachment)) throw new NotFoundError(`\u6CA1\u6709\u540D\u4E3A ${JSON.stringify(attachment)} \u7684\u9644\u4EF6\uFF1B\u53EF\u9009: ${JSON.stringify(names)}`);
      name = attachment;
    } else if (items.length === 1) {
      name = names[0];
    } else {
      throw new NotFoundError(`\u6761\u76EE\u6709 ${items.length} \u4E2A\u9644\u4EF6\uFF0C\u8BF7\u7528 attachment \u6307\u5B9A: ${JSON.stringify(names)}`);
    }
    const before = new Set((await this.sshList(signal)).keys);
    ensureLive();
    const tmp = path4.join(os2.tmpdir(), `kp-${crypto2.randomBytes(8).toString("hex")}.key`);
    try {
      const { rc, err } = await this.runCli(
        ["attachment-export", "-q", ...this.unlockArgs, this.db, entry, name, tmp],
        60,
        void 0,
        signal
      );
      ensureLive();
      if (rc !== 0) throw new Error(err.trim() || `\u5BFC\u51FA\u9644\u4EF6\u5931\u8D25 rc=${rc}`);
      const user = process.env.USERNAME || "";
      if (process.platform === "win32" && user) {
        try {
          await this.runTracked("icacls", [tmp, "/inheritance:r", "/grant:r", `${user}:F`], { timeoutMs: 15e3, signal });
        } catch (e) {
          if (e instanceof VaultLockedError) throw e;
        }
      }
      ensureLive();
      const cmd = [this.sshAddExe()];
      const life = Math.floor(Number(this.sshCfg.lifetime_sec) || 0);
      if (life > 0) cmd.push("-t", String(life));
      cmd.push(tmp);
      const r = await this.runTracked(cmd[0], cmd.slice(1), { timeoutMs: 3e4, signal });
      ensureLive();
      const addOut = decodeBuffer(r.stdout);
      const addErr = decodeBuffer(r.stderr);
      if (r.rc !== 0) throw new Error((addErr || addOut).trim() || `ssh-add \u5931\u8D25 rc=${r.rc}`);
    } finally {
      secureUnlink(tmp);
    }
    const after = (await this.sshList(signal)).keys;
    ensureLive();
    return {
      ok: true,
      entry,
      attachment: name,
      added: after.filter((k) => !before.has(k)),
      total: after.length,
      tmp_removed: !fs4.existsSync(tmp)
    };
  }
};

// src/broker/win.ts
import { spawn as spawn2 } from "node:child_process";
import readline from "node:readline";
var IS_WIN = process.platform === "win32";
function encodePs(script) {
  return Buffer.from(script, "utf16le").toString("base64");
}
function runPs(script, opts = {}) {
  return new Promise((resolve) => {
    if (!IS_WIN) {
      resolve({ code: 1, stdout: "", stderr: "Windows only" });
      return;
    }
    if (opts.signal?.aborted) {
      resolve({ code: 130, stdout: "", stderr: "\u5DF2\u53D6\u6D88" });
      return;
    }
    const env = { ...process.env, ...opts.env || {} };
    const child2 = spawn2(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePs(script)],
      { windowsHide: true, stdio: ["pipe", "pipe", "pipe"], env }
    );
    const out = [];
    const err = [];
    let done = false;
    let abortFallback;
    const onAbort = () => {
      if (done) return;
      try {
        child2.kill();
      } catch {
      }
      abortFallback = setTimeout(() => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve({ code: 130, stdout: Buffer.concat(out).toString("utf8"), stderr: "\u5DF2\u53D6\u6D88" });
      }, 1e3);
      abortFallback.unref?.();
    };
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      clearTimeout(abortFallback);
      opts.signal?.removeEventListener("abort", onAbort);
      try {
        child2.kill();
      } catch {
      }
      resolve({ code: 124, stdout: Buffer.concat(out).toString("utf8"), stderr: "PowerShell \u8D85\u65F6" });
    }, opts.timeoutMs ?? 3e4);
    child2.stdout.on("data", (d) => out.push(d));
    child2.stderr.on("data", (d) => err.push(d));
    child2.stdin.on("error", () => {
    });
    child2.on("error", (e) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      clearTimeout(abortFallback);
      opts.signal?.removeEventListener("abort", onAbort);
      resolve({ code: 1, stdout: "", stderr: String(e?.message || e) });
    });
    child2.on("close", (code) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      clearTimeout(abortFallback);
      opts.signal?.removeEventListener("abort", onAbort);
      resolve({ code: code ?? 1, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8") });
    });
    if (opts.input !== void 0) child2.stdin.end(opts.input, "utf8");
    else child2.stdin.end();
  });
}
var DPAPI_PS = [
  "$ErrorActionPreference = 'Stop'",
  "Add-Type -AssemblyName System.Security",
  "$raw = [Console]::In.ReadToEnd()",
  "$req = $raw | ConvertFrom-Json",
  "$data = [Convert]::FromBase64String([string]$req.data)",
  "$entropy = [Convert]::FromBase64String([string]$req.entropy)",
  "$scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser",
  "if ([string]$req.op -eq 'protect') {",
  "  $out = [System.Security.Cryptography.ProtectedData]::Protect($data, $entropy, $scope)",
  "} else {",
  "  $out = [System.Security.Cryptography.ProtectedData]::Unprotect($data, $entropy, $scope)",
  "}",
  "[Console]::Out.Write([Convert]::ToBase64String($out))"
].join("\n");
async function dpapiProtect(text, entropy) {
  if (!IS_WIN) throw new Error("DPAPI \u4EC5 Windows \u53EF\u7528");
  const input = JSON.stringify({
    op: "protect",
    data: Buffer.from(text, "utf8").toString("base64"),
    entropy: entropy.toString("base64")
  });
  const r = await runPs(DPAPI_PS, { input, timeoutMs: 3e4 });
  if (r.code !== 0) throw new Error((r.stderr || r.stdout || "DPAPI protect failed").trim());
  return Buffer.from(r.stdout.trim(), "base64");
}
async function dpapiUnprotect(blob, entropy) {
  if (!IS_WIN) throw new Error("DPAPI \u4EC5 Windows \u53EF\u7528");
  const input = JSON.stringify({
    op: "unprotect",
    data: blob.toString("base64"),
    entropy: entropy.toString("base64")
  });
  const r = await runPs(DPAPI_PS, { input, timeoutMs: 3e4 });
  if (r.code !== 0) throw new Error((r.stderr || r.stdout || "DPAPI unprotect failed").trim());
  const out = Buffer.from(r.stdout.trim(), "base64").toString("utf8");
  if (!out) throw new Error("DPAPI \u89E3\u5BC6\u7ED3\u679C\u4E3A\u7A7A");
  return out;
}
var HELLO_PS = [
  "$ErrorActionPreference = 'Stop'",
  "try {",
  "  Add-Type -AssemblyName System.Runtime.WindowsRuntime",
  "  $null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime]",
  "} catch {",
  "  Write-Output 'Unavailable'",
  "  exit 0",
  "}",
  "$asTask = ([WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {",
  "  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'",
  "})[0]",
  "function Await($op, $type) {",
  "  try {",
  "    $task = $asTask.MakeGenericMethod($type).Invoke($null, @($op))",
  "    if (-not $task.Wait(20000)) { return $null }",
  "    return $task.Result",
  "  } catch { return $null }",
  "}",
  "$avail = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])",
  "$mode = $env:KP_HELLO_MODE",
  "if ($mode -eq 'check') {",
  `  if ($null -eq $avail) { Write-Output 'Unavailable' } else { Write-Output "$avail" }`,
  "  exit 0",
  "}",
  `if ("$avail" -ne 'Available') {`,
  "  Write-Output 'Unavailable'",
  "  exit 0",
  "}",
  "$reason = if ($env:KP_HELLO_REASON) { $env:KP_HELLO_REASON } else { 'Unlock kp-broker vault' }",
  "$result = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($reason)) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])",
  `if ($null -eq $result) { Write-Output 'Unavailable' } else { Write-Output "$result" }`
].join("\n");
async function helloAvailable() {
  if (!IS_WIN) return false;
  const r = await runPs(HELLO_PS, { timeoutMs: 15e3, env: { KP_HELLO_MODE: "check", KP_HELLO_REASON: "" } });
  return r.stdout.trim() === "Available";
}
async function helloVerify(reason) {
  if (!IS_WIN) return false;
  const r = await runPs(HELLO_PS, {
    timeoutMs: 6e4,
    env: { KP_HELLO_MODE: "verify", KP_HELLO_REASON: reason || "Unlock kp-broker vault" }
  });
  return r.stdout.trim() === "Verified";
}
var APPROVE_PS = [
  "$ErrorActionPreference = 'Stop'",
  "Add-Type -AssemblyName System.Windows.Forms",
  "Add-Type -AssemblyName System.Drawing",
  "[System.Windows.Forms.Application]::EnableVisualStyles()",
  "$form = New-Object System.Windows.Forms.Form",
  "$form.Text = 'Credential bridge \xB7 \u5BA1\u6279'",
  "$form.TopMost = $true",
  "$form.StartPosition = 'CenterScreen'",
  "$form.Width = 580",
  "$form.Height = 280",
  "$form.FormBorderStyle = 'FixedDialog'",
  "$form.MaximizeBox = $false",
  "$form.MinimizeBox = $false",
  "$form.Tag = 'deny'",
  "$msg = New-Object System.Windows.Forms.Label",
  "$msg.Dock = 'Fill'",
  "$msg.Padding = '20,16,20,10'",
  '$msg.Text = "AI \u60F3\u7528\u51ED\u636E\u6761\u76EE\u300C$env:KP_APPROVE_ENTRY\u300D\u6267\u884C $env:KP_APPROVE_ACTION\uFF0C\u8BBF\u95EE\u4E3B\u673A $env:KP_APPROVE_HOST\u3002`r`n`r`n\u8BF4\u660E\uFF08\u672A\u6838\u9A8C\uFF09\uFF1A$env:KP_APPROVE_DETAIL"',
  "$form.Controls.Add($msg)",
  "$bar = New-Object System.Windows.Forms.Panel",
  "$bar.Dock = 'Bottom'",
  "$bar.Height = 52",
  "$form.Controls.Add($bar)",
  "$b1 = New-Object System.Windows.Forms.Button",
  "$b1.Text = '\u5141\u8BB8\u8FD9\u4E00\u6B21'",
  "$b1.Left = 20; $b1.Top = 12; $b1.Width = 160",
  "$b1.Add_Click({ $form.Tag = 'once'; $form.Close() })",
  "$bar.Controls.Add($b1)",
  "$b2 = New-Object System.Windows.Forms.Button",
  "$b2.Text = '\u9501\u5B9A\u524D\u4E00\u76F4\u5141\u8BB8'",
  "$b2.Left = 188; $b2.Top = 12; $b2.Width = 160",
  "$b2.Add_Click({ $form.Tag = 'until_lock'; $form.Close() })",
  "$bar.Controls.Add($b2)",
  "$b3 = New-Object System.Windows.Forms.Button",
  "$b3.Text = '\u62D2\u7EDD'",
  "$b3.Left = 356; $b3.Top = 12; $b3.Width = 160",
  "$b3.Add_Click({ $form.Tag = 'deny'; $form.Close() })",
  "$bar.Controls.Add($b3)",
  "$form.Add_Shown({ $form.Activate() })",
  "$timer = New-Object System.Windows.Forms.Timer",
  "$timer.Interval = [Math]::Max(1000, [int]$env:KP_APPROVE_TIMEOUT * 1000)",
  "$timer.Add_Tick({ $timer.Stop(); $form.Tag = 'deny'; $form.Close() })",
  "$timer.Start()",
  "$null = $form.ShowDialog()",
  "$timer.Stop()",
  "[Console]::Out.Write([string]$form.Tag)"
].join("\n");
async function desktopApprover(args) {
  if (!IS_WIN) return "deny";
  if (args.signal?.aborted) return "deny";
  const r = await runPs(APPROVE_PS, {
    timeoutMs: (Math.max(5, args.timeout) + 15) * 1e3,
    signal: args.signal,
    env: {
      KP_APPROVE_ENTRY: args.entry,
      KP_APPROVE_ACTION: args.action,
      KP_APPROVE_HOST: args.host || "",
      KP_APPROVE_DETAIL: String(args.detail || "").slice(0, 400),
      KP_APPROVE_TIMEOUT: String(Math.max(1, args.timeout))
    }
  });
  const choice = r.stdout.trim().toLowerCase();
  return ["once", "until_lock", "deny"].includes(choice) ? choice : "deny";
}
var LOCK_WATCH_PS = [
  "$ErrorActionPreference = 'Stop'",
  "Add-Type -TypeDefinition @'",
  "using System;",
  "using System.Runtime.InteropServices;",
  "using System.Text;",
  "public static class KpDesktop {",
  '  [DllImport("user32.dll", SetLastError=true)] public static extern IntPtr OpenInputDesktop(uint f, bool inherit, uint access);',
  '  [DllImport("user32.dll", SetLastError=true)] public static extern bool CloseDesktop(IntPtr h);',
  '  [DllImport("user32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool GetUserObjectInformationW(IntPtr h, int idx, StringBuilder buf, uint len, out uint needed);',
  "  public static string State() {",
  "    IntPtr h = OpenInputDesktop(0, false, 0x0001);",
  '    if (h == IntPtr.Zero) return "locked";',
  "    try {",
  "      var sb = new StringBuilder(256);",
  "      uint needed;",
  '      if (!GetUserObjectInformationW(h, 2, sb, 512, out needed)) return "unknown";',
  '      return sb.ToString().Trim().ToLowerInvariant() == "default" ? "unlocked" : "locked";',
  "    } finally { CloseDesktop(h); }",
  "  }",
  "}",
  "'@",
  "$last = ''",
  "while ($true) {",
  "  try { $s = [KpDesktop]::State() } catch { $s = 'unknown' }",
  "  if (($s -eq 'locked' -or $s -eq 'unlocked') -and $s -ne $last) {",
  "    Write-Output $s",
  "    [Console]::Out.Flush()",
  "    $last = $s",
  "  }",
  "  Start-Sleep -Milliseconds 1500",
  "}"
].join("\n");
function startDesktopLockWatcher(onLocked) {
  if (!IS_WIN) return null;
  let child2;
  try {
    child2 = spawn2(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePs(LOCK_WATCH_PS)],
      { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] }
    );
  } catch {
    return null;
  }
  child2.on("error", () => {
  });
  const rl = readline.createInterface({ input: child2.stdout });
  rl.on("line", (line) => {
    if (line.trim() === "locked") {
      try {
        onLocked();
      } catch {
      }
    }
  });
  let stopped = false;
  return {
    stop() {
      if (stopped) return;
      stopped = true;
      try {
        rl.close();
      } catch {
      }
      try {
        child2.kill();
      } catch {
      }
    }
  };
}

// src/broker/broker.ts
function monoSeconds() {
  return Number(process.hrtime.bigint()) / 1e9;
}
function grantKey(entry, host, action) {
  return JSON.stringify([entry, host, action]);
}
function parseGrantKey(key) {
  const [entry, host, action] = JSON.parse(key);
  return { entry, host, action };
}
var Broker = class _Broker {
  cfg;
  vault;
  token;
  started;
  host;
  port;
  approver;
  auditLog;
  stateDir;
  masterFile;
  grants = /* @__PURE__ */ new Set();
  pending = /* @__PURE__ */ new Map();
  approvalHistory = [];
  lastActivity = monoSeconds();
  unlockFailures = 0;
  lockoutUntil = 0;
  guardClock = null;
  desktopProbe = null;
  onConfigChanged;
  /** Set by main when this broker is owned by the DSH host process. */
  owner = { managed: false, pid: null };
  constructor(cfg, vault, token, auditLog, stateDir, approver) {
    this.cfg = cfg;
    this.vault = vault;
    this.token = token;
    this.auditLog = auditLog;
    this.stateDir = stateDir;
    this.masterFile = path5.join(stateDir, "master.dpapi");
    this.started = Date.now() / 1e3;
    this.host = String(cfg.host || "127.0.0.1");
    this.port = Number(cfg.port || 18765);
    this.approver = approver;
  }
  /** Append one audit record; returns false when the write failed. */
  audit(rec) {
    return this.auditLog.append(rec);
  }
  touch() {
    this.lastActivity = monoSeconds();
  }
  autoLockIfIdle(now = monoSeconds()) {
    const sec = this.cfg?.security || {};
    if (sec.lock_mode === "dsh_session") return false;
    const minutes = Number(sec.idle_lock_minutes || 0);
    if (!(minutes > 0) || this.vault.isLocked()) return false;
    if (now - this.lastActivity >= minutes * 60) return this.lockNow("idle", { idle_minutes: minutes });
    return false;
  }
  /** Lock and drop derived authority (grants, pending approvals). */
  lockNow(reason, extra = {}) {
    if (this.vault.isLocked()) return false;
    if (!this.vault.lock()) return false;
    this.grants.clear();
    this.denyAllApprovals();
    this.audit({ action: "auto-lock", reason, ...extra });
    return true;
  }
  /** 只有标准模式才需要锁屏监听；会话保持模式不随锁屏锁定。 */
  shouldWatchLockScreen() {
    const sec = this.cfg?.security || {};
    return sec.lock_mode !== "dsh_session" && Boolean(sec.lock_on_lock_screen);
  }
  /** 处理锁屏事件时再读一次当前配置，避免热切换会话保持模式后遗留事件误锁。 */
  lockOnLockScreen() {
    if (!this.shouldWatchLockScreen()) return false;
    return this.lockNow("session-lock");
  }
  /**
   * Best-effort lock-screen and sleep/resume detection. The desktop probe is
   * injected (main wires the PowerShell watcher; tests inject a stub).
   */
  checkSessionGuards(nowWall = Date.now() / 1e3, nowMono2 = monoSeconds()) {
    const sec = this.cfg?.security || {};
    if (this.vault.isLocked()) {
      this.guardClock = null;
      return false;
    }
    if (sec.lock_mode === "dsh_session") {
      this.guardClock = null;
      return false;
    }
    const prev = this.guardClock;
    this.guardClock = [nowWall, nowMono2];
    if (sec.lock_on_lock_screen && this.desktopProbe && this.desktopProbe() === true) {
      return this.lockNow("session-lock");
    }
    if (sec.lock_on_resume && prev) {
      const slept = nowWall - prev[0] - (nowMono2 - prev[1]);
      if (slept > 30) return this.lockNow("resume", { slept_sec: Math.round(slept * 10) / 10 });
    }
    return false;
  }
  /**
   * Re-read config.json. Policy/security/exec/http hot-reload in place; a
   * changed vault path or keepassxc-cli rebuilds the Vault locked and clears
   * derived authority. `--database` runtime override survives policy saves.
   */
  async reloadConfig(loadConfig2) {
    const configPath = this.cfg._config_path || path5.join(this.stateDir, "config.json");
    const previousLockMode = this.cfg?.security?.lock_mode === "dsh_session" ? "dsh_session" : "standard";
    const newCfg = loadConfig2(configPath);
    const nextLockMode = newCfg.security?.lock_mode === "dsh_session" ? "dsh_session" : "standard";
    const dbOverride = this.cfg._database_override;
    if (dbOverride) {
      newCfg.database = dbOverride;
      newCfg._database_override = dbOverride;
    }
    newCfg._config_path = path5.resolve(configPath);
    newCfg.host = this.host;
    newCfg.port = this.port;
    const norm = (p) => {
      const abs = path5.resolve(String(p));
      return process.platform === "win32" ? abs.toLowerCase() : abs;
    };
    const oldDb = norm(this.vault.db);
    const newDb = norm(String(newCfg.database));
    const same = oldDb === newDb && norm(String(newCfg.keepassxc_cli || "")) === norm(String(this.vault.cli));
    if (!same) {
      let dbStat = null;
      try {
        dbStat = fs5.statSync(newCfg.database);
      } catch {
        dbStat = null;
      }
      if (!dbStat || !dbStat.isFile()) throw new ValidationError(`\u51ED\u8BC1\u5E93\u6587\u4EF6\u4E0D\u5B58\u5728\uFF1A${newCfg.database}`);
      let cliStat = null;
      try {
        cliStat = fs5.statSync(newCfg.keepassxc_cli);
      } catch {
        cliStat = null;
      }
      if (!cliStat || !cliStat.isFile()) throw new ValidationError(`keepassxc-cli \u4E0D\u5B58\u5728\uFF1A${newCfg.keepassxc_cli}`);
    }
    if (!same) {
      this.denyAllApprovals();
      this.grants.clear();
      try {
        if (!this.vault.lock()) this.vault.cancelOperations();
      } catch {
      }
      this.vault = new Vault(newCfg, [...this.vault.unlockArgs], null);
      try {
        if (fs5.existsSync(this.masterFile)) fs5.unlinkSync(this.masterFile);
      } catch {
      }
    } else {
      const v = this.vault;
      v.sshCfg = newCfg.ssh || {};
      v.overrides = newCfg.command_overrides || {};
      v.cli = String(newCfg.keepassxc_cli);
      v.db = String(newCfg.database);
    }
    this.cfg = newCfg;
    if (nextLockMode === "dsh_session" || previousLockMode === "dsh_session") {
      try {
        if (fs5.existsSync(this.masterFile)) fs5.unlinkSync(this.masterFile);
      } catch {
      }
    }
    this.touch();
    try {
      this.onConfigChanged?.();
    } catch {
    }
    return {
      vaultChanged: !same,
      locked: this.vault.isLocked(),
      database: this.vault.db,
      remembered: fs5.existsSync(this.masterFile)
    };
  }
  // ------------------------------------------------------------ approvals
  queueApproval(entry, action, host, detail, timeout, signal) {
    const aid = crypto3.randomBytes(6).toString("hex");
    return new Promise((resolve) => {
      const item = {
        id: aid,
        entry,
        action,
        host,
        detail: String(detail || "").slice(0, 400),
        created: Date.now() / 1e3,
        timeout: Math.max(1, Math.floor(timeout)),
        decision: null,
        finish: () => void 0
      };
      let settled = false;
      let timer = null;
      let onAbort;
      const finish = (choice) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        if (onAbort) signal?.removeEventListener("abort", onAbort);
        const finalChoice = item.decision ?? choice;
        this.pending.delete(aid);
        const normalized = ["once", "until_lock", "deny"].includes(finalChoice) ? finalChoice : "deny";
        this.recordApprovalHistory(item, finalChoice === "timeout" ? "timeout" : normalized);
        resolve(normalized);
      };
      item.finish = finish;
      this.pending.set(aid, item);
      timer = setTimeout(() => {
        if (item.decision === null) item.decision = "timeout";
        finish("deny");
      }, item.timeout * 1e3);
      timer.unref?.();
      onAbort = () => {
        if (item.decision === null) item.decision = "deny";
        finish("deny");
      };
      if (signal) {
        if (signal.aborted) onAbort();
        else signal.addEventListener("abort", onAbort, { once: true });
      }
    });
  }
  listApprovals() {
    return [...this.pending.values()].map((it) => ({
      id: it.id,
      entry: it.entry,
      action: it.action,
      host: it.host,
      detail: it.detail,
      created: it.created,
      timeout: it.timeout
    }));
  }
  recordApprovalHistory(item, decision) {
    const rec = {
      id: item.id,
      entry: item.entry,
      action: item.action,
      host: item.host,
      detail: item.detail || "",
      created: item.created,
      timeout: item.timeout,
      decision,
      decided_at: Date.now() / 1e3
    };
    this.approvalHistory.push(rec);
    if (this.approvalHistory.length > 100) this.approvalHistory = this.approvalHistory.slice(-100);
  }
  listApprovalHistory(limit = 30) {
    return [...this.approvalHistory.slice(-Math.max(1, Math.floor(limit)))].reverse();
  }
  listGrants() {
    return [...this.grants].map(parseGrantKey).sort((a, b) => {
      return a.entry.localeCompare(b.entry) || a.host.localeCompare(b.host) || a.action.localeCompare(b.action);
    });
  }
  revokeGrants(entry, host, action) {
    const targetHost = normHost(host);
    const removed = [];
    for (const g of this.grants) {
      const p = parseGrantKey(g);
      if (p.entry === entry && p.host === targetHost && (!action || p.action === action)) removed.push(g);
    }
    for (const g of removed) this.grants.delete(g);
    if (removed.length) {
      this.audit({ action: "grants-revoke", entry, host: targetHost, op: action || "", count: removed.length });
    }
    return removed.length;
  }
  decideApproval(aid, choice) {
    if (!["once", "until_lock", "deny"].includes(choice)) return false;
    const it = this.pending.get(aid);
    if (!it || it.decision !== null) return false;
    it.decision = choice;
    it.finish(choice);
    return true;
  }
  denyAllApprovals() {
    for (const it of [...this.pending.values()]) {
      if (it.decision === null) {
        it.decision = "deny";
        it.finish("deny");
      }
    }
  }
  // ------------------------------------------------------------ usage & host policy
  usageIndex(maxLines = 5e3) {
    const entries = {};
    let lastUnlock = null;
    let lines;
    try {
      lines = fs5.readFileSync(this.auditLog.auditFile, "utf8").split(/\r?\n/).filter((l) => l.length > 0);
      lines = lines.slice(-maxLines);
    } catch {
      lines = [];
    }
    for (const ln of lines) {
      let rec;
      try {
        rec = JSON.parse(ln);
      } catch {
        continue;
      }
      if (!rec || typeof rec !== "object") continue;
      const ts = rec.ts;
      const action = rec.action;
      if ((action === "unlock" || action === "unlock+remember") && rec.ok && typeof ts === "string") {
        if (lastUnlock === null || ts > lastUnlock) lastUnlock = ts;
      }
      const entry = rec.entry;
      if ((action === "http" || action === "exec" || action === "ssh-load") && typeof entry === "string" && entry && !rec.blocked && !rec.error) {
        const cur = entries[entry] ??= { count: 0, last_used: "", last_action: "" };
        cur.count++;
        if (typeof ts === "string" && ts >= cur.last_used) {
          cur.last_used = ts;
          cur.last_action = action;
        }
      }
    }
    return { entries, last_unlock: lastUnlock };
  }
  async allowedHosts(entry) {
    const pol = this.cfg.policy || {};
    const allow = /* @__PURE__ */ new Set();
    for (const h of pol.default_allow_hosts || []) {
      const n = normHost(h);
      if (n) allow.add(n);
    }
    const byEntry = pol.entry_hosts || {};
    const names = [entry];
    let item = null;
    try {
      item = await this.vault.findItem(entry);
    } catch {
      item = null;
    }
    if (item) {
      names.push(item.title || "", item.path || "");
      const uh = urlHost(item.url || "");
      if (uh) allow.add(uh);
    }
    for (const nm of names) {
      for (const h of byEntry[nm] || []) {
        const n = normHost(h);
        if (n) allow.add(n);
      }
    }
    return allow;
  }
  async describeItems(items) {
    const usage = this.usageIndex().entries;
    const out = [];
    for (const r of items) {
      const row = { ...r };
      const p = String(row.path || "");
      row.allowed_hosts = [...await this.allowedHosts(p)].sort();
      const u = usage[p] || { count: 0, last_used: "" };
      row.last_used = u.last_used || null;
      row.use_count = u.count;
      out.push(row);
    }
    return out;
  }
  async authorizeHost(entry, host, action, detail = "", signal) {
    const pol = this.cfg.policy || {};
    const h = normHost(host);
    if (!h) return [true, null];
    if (signal?.aborted) return [false, "\u8BF7\u6C42\u5DF2\u53D6\u6D88"];
    if (this.vault.isLocked()) return [false, "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A"];
    const vaultRef = this.vault;
    const epoch = vaultRef.epoch;
    const key = grantKey(entry, h, action);
    if (h && ((await this.allowedHosts(entry)).has(h) || this.grants.has(key))) {
      if (signal?.aborted) return [false, "\u8BF7\u6C42\u5DF2\u53D6\u6D88"];
      if (this.vault !== vaultRef || this.vault.isLocked() || this.vault.epoch !== epoch) {
        return [false, "\u51ED\u8BC1\u5E93\u5728\u6388\u6743\u671F\u95F4\u5DF2\u9501\u5B9A\u6216\u91CD\u65B0\u89E3\u9501\uFF0C\u672C\u6B21\u8BF7\u6C42\u88AB\u62D2\u7EDD"];
      }
      return [true, null];
    }
    if (pol.approve_unknown_hosts) {
      const timeout = Math.floor(Number(pol.approval_timeout_sec ?? 45) || 45);
      let choice = "deny";
      try {
        if (String(pol.approval_mode ?? "tk").toLowerCase() === "dsh") {
          choice = await this.queueApproval(entry, action, h, detail, timeout, signal);
        } else if (this.approver) {
          choice = await this.approver({ entry, action, host: h, detail, timeout, signal });
        }
      } catch {
        choice = "deny";
      }
      if (signal?.aborted) {
        this.audit({ action: "approve", entry, host: h, op: action, choice: "deny", reason: "request-cancelled" });
        return [false, "\u8BF7\u6C42\u5DF2\u53D6\u6D88"];
      }
      if (choice === "once" || choice === "until_lock") {
        if (this.vault !== vaultRef || this.vault.isLocked() || this.vault.epoch !== epoch) {
          this.audit({
            action: "approve",
            entry,
            host: h,
            op: action,
            choice: "deny",
            reason: "vault-locked-or-reunlocked-during-approval"
          });
          return [false, "\u51ED\u8BC1\u5E93\u5728\u5BA1\u6279\u671F\u95F4\u5DF2\u9501\u5B9A\u6216\u91CD\u65B0\u89E3\u9501\uFF0C\u672C\u6B21\u8BF7\u6C42\u88AB\u62D2\u7EDD"];
        }
        if (choice === "until_lock") this.grants.add(key);
        this.audit({ action: "approve", entry, host: h, op: action, choice });
        return [true, null];
      }
      this.audit({ action: "approve", entry, host: h, op: action, choice: "deny" });
      return [false, `\u7528\u6237\u62D2\u7EDD\u4E86\u300C${entry}\u300D\u8BBF\u95EE ${h}\uFF08${action}\uFF09`];
    }
    if (pol.host_enforcement === "enforce") {
      return [
        false,
        `\u300C${entry}\u300D\u4E0D\u5141\u8BB8\u8BBF\u95EE\u4E3B\u673A ${h}\uFF1A\u628A\u5B83\u52A0\u8FDB config.json \u7684 policy.entry_hosts[\u6761\u76EE\u540D]\uFF0C\u6216\u8BBE\u597D\u8BE5\u6761\u76EE\u7684 URL`
      ];
    }
    return [true, null];
  }
  // ------------------------------------------------------------ settings
  settingsSnapshot() {
    const pol = this.cfg.policy || {};
    const sec = this.cfg.security || {};
    return {
      policy: {
        host_enforcement: pol.host_enforcement ?? "off",
        approve_unknown_hosts: Boolean(pol.approve_unknown_hosts),
        approval_mode: pol.approval_mode ?? "tk",
        approval_timeout_sec: Math.floor(Number(pol.approval_timeout_sec ?? 45) || 45),
        entry_hosts: { ...pol.entry_hosts || {} },
        default_allow_hosts: [...pol.default_allow_hosts || []]
      },
      security: {
        idle_lock_minutes: Number(sec.idle_lock_minutes ?? 0) || 0,
        lock_mode: sec.lock_mode === "dsh_session" ? "dsh_session" : "standard",
        auto_unlock: Boolean(sec.auto_unlock ?? true),
        require_hello: Boolean(sec.require_hello ?? false),
        unlock_max_attempts: Math.floor(Number(sec.unlock_max_attempts ?? 5) || 5),
        unlock_lockout_sec: Math.floor(Number(sec.unlock_lockout_sec ?? 60) || 60),
        lock_on_lock_screen: Boolean(sec.lock_on_lock_screen ?? false),
        lock_on_resume: Boolean(sec.lock_on_resume ?? false)
      },
      grants: this.listGrants()
    };
  }
  static validateHostList(raw) {
    if (!Array.isArray(raw)) throw new ValidationError("\u4E3B\u673A\u5217\u8868\u5FC5\u987B\u662F\u6570\u7EC4");
    if (raw.length > 200) throw new ValidationError("\u4E3B\u673A\u5217\u8868\u8FC7\u957F\uFF08\u6700\u591A 200 \u9879\uFF09");
    const out = [];
    for (const value of raw) {
      if (typeof value !== "string") throw new ValidationError("\u4E3B\u673A\u5FC5\u987B\u662F\u5B57\u7B26\u4E32");
      const s = value.trim().toLowerCase();
      if (!s) continue;
      if (s.includes("://") || s.includes("/") || s.includes("\\") || /\s/.test(s)) {
        throw new ValidationError(`\u4E3B\u673A\u683C\u5F0F\u4E0D\u5408\u6CD5\uFF08\u53EA\u586B hostname\uFF0C\u4E0D\u8981\u5E26\u534F\u8BAE/\u8DEF\u5F84\uFF09\uFF1A${value}`);
      }
      const h = normHost(s);
      if (!h || h.length > 253) throw new ValidationError(`\u4E3B\u673A\u683C\u5F0F\u4E0D\u5408\u6CD5\uFF1A${value}`);
      if (!out.includes(h)) out.push(h);
    }
    return out;
  }
  async updateSettings(patch, loadConfig2) {
    if (!patch || typeof patch !== "object" || Array.isArray(patch)) throw new ValidationError("\u8BF7\u6C42\u5FC5\u987B\u662F JSON \u5BF9\u8C61");
    const allowed = /* @__PURE__ */ new Set([
      "host_enforcement",
      "approve_unknown_hosts",
      "approval_mode",
      "approval_timeout_sec",
      "idle_lock_minutes",
      "entry_hosts",
      "default_allow_hosts",
      "lock_on_lock_screen",
      "lock_on_resume",
      "lock_mode"
    ]);
    const unknown = Object.keys(patch).filter((k) => !allowed.has(k));
    if (unknown.length) throw new ValidationError("\u4E0D\u652F\u6301\u7684\u914D\u7F6E\u9879\uFF1A" + unknown.sort().join(", "));
    const newPol = {};
    const newSec = {};
    if ("host_enforcement" in patch) {
      if (patch.host_enforcement !== "off" && patch.host_enforcement !== "enforce") {
        throw new ValidationError("host_enforcement \u53EA\u80FD\u662F off \u6216 enforce");
      }
      newPol.host_enforcement = patch.host_enforcement;
    }
    if ("approve_unknown_hosts" in patch) {
      if (typeof patch.approve_unknown_hosts !== "boolean") throw new ValidationError("approve_unknown_hosts \u5FC5\u987B\u662F\u5E03\u5C14\u503C");
      newPol.approve_unknown_hosts = patch.approve_unknown_hosts;
    }
    if ("approval_mode" in patch) {
      if (patch.approval_mode !== "tk" && patch.approval_mode !== "dsh") throw new ValidationError("approval_mode \u53EA\u80FD\u662F tk \u6216 dsh");
      newPol.approval_mode = patch.approval_mode;
    }
    if ("approval_timeout_sec" in patch) {
      const timeout = Number(patch.approval_timeout_sec);
      if (!Number.isInteger(timeout)) throw new ValidationError("approval_timeout_sec \u5FC5\u987B\u662F\u6574\u6570");
      if (timeout < 5 || timeout > 600) throw new ValidationError("approval_timeout_sec \u9700\u5728 5~600 \u79D2\u4E4B\u95F4");
      newPol.approval_timeout_sec = timeout;
    }
    if ("default_allow_hosts" in patch) newPol.default_allow_hosts = _Broker.validateHostList(patch.default_allow_hosts);
    if ("entry_hosts" in patch) {
      const rawMap = patch.entry_hosts;
      if (!rawMap || typeof rawMap !== "object" || Array.isArray(rawMap)) throw new ValidationError("entry_hosts \u5FC5\u987B\u662F\u5BF9\u8C61");
      const keys = Object.keys(rawMap);
      if (keys.length > 1e3) throw new ValidationError("entry_hosts \u6761\u76EE\u8FC7\u591A");
      const cleaned = {};
      for (const entry of keys) {
        if (typeof entry !== "string" || !entry.trim()) throw new ValidationError("entry_hosts \u7684\u6761\u76EE\u540D\u5FC5\u987B\u662F\u975E\u7A7A\u5B57\u7B26\u4E32");
        if (entry.length > 300) throw new ValidationError("entry_hosts \u7684\u6761\u76EE\u540D\u8FC7\u957F");
        const hostList = _Broker.validateHostList(rawMap[entry]);
        if (hostList.length) cleaned[entry.trim()] = hostList;
      }
      newPol.entry_hosts = cleaned;
    }
    if ("idle_lock_minutes" in patch) {
      const minutes = Number(patch.idle_lock_minutes);
      if (!Number.isFinite(minutes)) throw new ValidationError("idle_lock_minutes \u5FC5\u987B\u662F\u6570\u5B57");
      if (minutes < 0 || minutes > 1440) throw new ValidationError("idle_lock_minutes \u9700\u5728 0~1440 \u5206\u949F\u4E4B\u95F4");
      newSec.idle_lock_minutes = Math.round(minutes * 100) / 100;
    }
    for (const key of ["lock_on_lock_screen", "lock_on_resume"]) {
      if (key in patch) {
        if (typeof patch[key] !== "boolean") throw new ValidationError(`${key} \u5FC5\u987B\u662F\u5E03\u5C14\u503C`);
        newSec[key] = patch[key];
      }
    }
    if ("lock_mode" in patch) {
      if (patch.lock_mode !== "standard" && patch.lock_mode !== "dsh_session") {
        throw new ValidationError("lock_mode \u53EA\u80FD\u662F standard \u6216 dsh_session");
      }
      newSec.lock_mode = patch.lock_mode;
    }
    const cfgPath = this.cfg._config_path || path5.join(this.stateDir, "config.json");
    const raw = JSON.parse(fs5.readFileSync(cfgPath, "utf8"));
    raw.policy = { ...raw.policy || {}, ...newPol };
    raw.security = { ...raw.security || {}, ...newSec };
    atomicWriteConfig(cfgPath, raw);
    const res = await this.reloadConfig(loadConfig2);
    return { ok: true, ...res, ...this.settingsSnapshot() };
  }
  async setDatabase(rawPath, loadConfig2) {
    const cfgPath = this.cfg._config_path || path5.join(this.stateDir, "config.json");
    const label = String(rawPath ?? "").trim();
    if (!label) throw new ValidationError("\u8BF7\u586B\u5199\u51ED\u8BC1\u5E93\u6587\u4EF6\u8DEF\u5F84");
    const rawText = fs5.readFileSync(cfgPath, "utf8");
    const raw = JSON.parse(rawText);
    let newAbs;
    try {
      newAbs = validateVaultPath(label, configRoot(raw, cfgPath));
    } catch (e) {
      throw new ValidationError(String(e?.message || e));
    }
    const same = (process.platform === "win32" ? newAbs.toLowerCase() : newAbs) === (process.platform === "win32" ? path5.resolve(this.vault.db).toLowerCase() : path5.resolve(this.vault.db));
    if (same) {
      return { ok: true, vaultChanged: false, locked: this.vault.isLocked(), database: this.vault.db, remembered: fs5.existsSync(this.masterFile) };
    }
    raw.database = newAbs;
    atomicWriteConfig(cfgPath, raw);
    const previousOverride = this.cfg._database_override;
    delete this.cfg._database_override;
    try {
      const res = await this.reloadConfig(loadConfig2);
      this.audit({ action: "database-set", ok: true, vaultChanged: res.vaultChanged, database: res.database });
      return { ok: true, ...res };
    } catch (e) {
      try {
        const tmp = `${cfgPath}.restore-${process.pid}-${Date.now()}`;
        fs5.writeFileSync(tmp, rawText, "utf8");
        fs5.renameSync(tmp, cfgPath);
      } catch {
      }
      if (previousOverride) this.cfg._database_override = previousOverride;
      this.audit({ action: "database-set", ok: false, error: String(e?.message || e) });
      throw e;
    }
  }
  // ------------------------------------------------------------ unlock helpers
  async rememberPassword(pw) {
    if (this.cfg?.security?.lock_mode === "dsh_session") {
      throw new ValidationError("\u4F1A\u8BDD\u4FDD\u6301\u89E3\u9501\u6A21\u5F0F\u4E0D\u4FDD\u5B58\u4E3B\u5BC6\u7801\uFF08DSH \u91CD\u542F\u540E\u9700\u91CD\u65B0\u89E3\u9501\uFF09");
    }
    const blob = await dpapiProtect(pw, dpapiEntropy(this.vault.db));
    fs5.mkdirSync(this.stateDir, { recursive: true });
    fs5.writeFileSync(this.masterFile, blob);
  }
  async tryAutoUnlock(master, opts = {}) {
    const sec = this.cfg.security || {};
    if (sec.lock_mode === "dsh_session") {
      return { master: null, note: "[auto-unlock] \u4F1A\u8BDD\u4FDD\u6301\u89E3\u9501\u6A21\u5F0F\uFF1A\u4E0D\u81EA\u52A8\u89E3\u9501\uFF0CDSH \u91CD\u542F\u540E\u9700\u91CD\u65B0\u8F93\u5165\u4E3B\u5BC6\u7801" };
    }
    if (master === null && sec.auto_unlock !== false && fs5.existsSync(this.masterFile)) {
      try {
        if (sec.require_hello) {
          const avail = await helloAvailable();
          if (!avail) throw new Error("Windows Hello \u4E0D\u53EF\u7528\uFF08\u672A\u8BBE\u7F6E PIN/\u751F\u7269\u8BC6\u522B\u6216\u8BBE\u5907\u4E0D\u652F\u6301\uFF09");
          const ok = await helloVerify("\u89E3\u9501 kp-broker \u51ED\u8BC1\u5E93");
          if (!ok) throw new Error("Windows Hello \u9A8C\u8BC1\u672A\u901A\u8FC7");
        }
        const plain = await dpapiUnprotect(fs5.readFileSync(this.masterFile), dpapiEntropy(this.vault.db));
        return { master: plain, note: "[auto-unlock] \u7528\u5DF2\u8BB0\u4F4F\u7684\u4E3B\u5BC6\u7801\uFF08DPAPI\uFF09\u89E3\u9501\u2026" };
      } catch (e) {
        return { master: null, note: `[auto-unlock] \u8DF3\u8FC7\u81EA\u52A8\u89E3\u9501: ${e?.message || e}` };
      }
    }
    return { master };
  }
  async verifyUnlock(pw) {
    await this.vault.doUnlock(pw, true);
  }
};

// src/broker/config.ts
import fs6 from "node:fs";
import path6 from "node:path";
function whichCommand2(prog) {
  if (!prog) return null;
  if (path6.isAbsolute(prog) && fs6.existsSync(prog)) return prog;
  const dirs = (process.env.PATH || "").split(path6.delimiter).map((d) => d.trim().replace(/^"|"$/g, "")).filter(Boolean);
  const exts = process.platform === "win32" ? (process.env.PATHEXT || ".COM;.EXE;.BAT;.CMD").split(";").filter((e) => /^\.(exe|com)$/i.test(e)) : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const cand = path6.join(dir, prog + ext);
      try {
        if (fs6.statSync(cand).isFile()) return cand;
      } catch {
      }
    }
  }
  return null;
}
function loadConfig(configPath) {
  const abs = path6.resolve(configPath);
  const rawText = fs6.readFileSync(abs, "utf8");
  const cfg = JSON.parse(rawText);
  for (const key of ["database", "index_file"]) {
    const resolved = configPathValue(cfg, key, abs);
    if (resolved) cfg[key] = resolved;
  }
  if (typeof cfg.keepassxc_cli === "string" && cfg.keepassxc_cli.trim()) {
    const rawCli = cfg.keepassxc_cli.trim();
    if (isPathLike(rawCli)) {
      const resolved = configPathValue(cfg, "keepassxc_cli", abs);
      if (resolved) cfg.keepassxc_cli = resolved;
    } else {
      cfg.keepassxc_cli = rawCli;
    }
  }
  const cli = cfg.keepassxc_cli;
  if (typeof cli === "string" && cli) {
    let exists = false;
    try {
      exists = fs6.statSync(cli).isFile();
    } catch {
      exists = false;
    }
    if (!exists) {
      const found = whichCommand2(cli);
      if (found) cfg.keepassxc_cli = found;
    }
  }
  const defaults = defaultBrokerConfig();
  cfg.host = typeof cfg.host === "string" && cfg.host.trim() ? cfg.host : defaults.host;
  cfg.port ??= defaults.port;
  const mergeSection = (key) => {
    const supplied = cfg[key];
    const extra = supplied && typeof supplied === "object" && !Array.isArray(supplied) ? supplied : {};
    return { ...structuredClone(defaults[key]), ...extra };
  };
  cfg.exec = mergeSection("exec");
  cfg.ssh = mergeSection("ssh");
  cfg.command_overrides ??= {};
  cfg.write = mergeSection("write");
  cfg.security = mergeSection("security");
  cfg.policy = mergeSection("policy");
  cfg.http = mergeSection("http");
  cfg._config_path = abs;
  return cfg;
}

// src/broker/http.ts
import crypto4 from "node:crypto";
import fs7 from "node:fs";
import http from "node:http";
import https from "node:https";
import path7 from "node:path";
var VERSION = "3.2.0";
function timingSafeEqual(a, b) {
  const ha = crypto4.createHash("sha256").update(a).digest();
  const hb = crypto4.createHash("sha256").update(b).digest();
  return crypto4.timingSafeEqual(ha, hb);
}
function send(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  try {
    res.writeHead(code, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": String(body.length)
    });
    res.end(body);
  } catch {
  }
}
function errorText(e) {
  return String(e?.message || e);
}
function lockedDenial(why) {
  return /^凭证库(?:已锁定|在(?:授权|审批)期间已锁定或重新解锁)/.test(String(why || ""));
}
async function readBody(req) {
  const rawLen = req.headers["content-length"];
  const n = Number(rawLen || 0);
  if (!n || n <= 0 || n > 1e6) {
    req.resume();
    return {};
  }
  return await new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size <= 1e6) chunks.push(c);
    });
    req.on("end", () => {
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        resolve(parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {});
      } catch {
        resolve({});
      }
    });
    req.on("error", () => resolve({}));
  });
}
function forceFlag(v) {
  return ["1", "true", "yes"].includes(String(v ?? "").toLowerCase());
}
function intParam(v, fallback) {
  const n = Number(v);
  return Number.isFinite(n) ? Math.floor(n) : fallback;
}
function renderIndex(items, db) {
  const lines = [
    "---",
    "title: \u51ED\u8BC1\u7D22\u5F15\uFF08\u81EA\u52A8\u751F\u6210\uFF0C\u4E0D\u542B\u5BC6\u7801\uFF09",
    "tags: [\u51ED\u8BC1, \u7D22\u5F15, \u4FDD\u9669\u7BB1]",
    `updated: ${localStamp().slice(0, 10)}`,
    "source: kp-broker /index",
    "status: stable",
    "---",
    "",
    "# \u51ED\u8BC1\u7D22\u5F15",
    "",
    "> **\u672C\u6587\u4EF6\u7531 kp-broker \u81EA\u52A8\u751F\u6210\uFF0C\u53EA\u542B\u6761\u76EE\u540D / \u7528\u6237\u540D / URL\uFF0C\u4E0D\u542B\u4EFB\u4F55\u5BC6\u7801\u3002**",
    "> \u7528\u9014\uFF1A\u8BA9 AI \u77E5\u9053\u300C\u6709\u54EA\u4E9B\u8D26\u53F7\u300D\uFF0C\u7528\u4E8E\u56DE\u7B54\u300C\u6211\u6709\u54EA\u4E9B\u8D26\u53F7\u300D\u300C\u8FD9\u4E2A\u7CFB\u7EDF\u8BE5\u7528\u54EA\u4E2A\u8D26\u53F7\u300D\u7C7B\u95EE\u9898\u3002",
    "> \u5BC6\u7801\u4E00\u5F8B\u901A\u8FC7 `kp exec` \u7531 broker \u6CE8\u5165\uFF0CAI \u4E0D\u53EF\u89C1\u3002",
    `> \u5E93\u6587\u4EF6\uFF1A\`${db}\``,
    "",
    "| # | \u6761\u76EE | \u7528\u6237\u540D | URL |",
    "|---|------|--------|-----|"
  ];
  const cell = (s) => String(s || "").replace(/\|/g, "\\|").replace(/\n/g, " ").trim();
  items.forEach((r, i) => lines.push(`| ${i + 1} | ${cell(r.path)} | ${cell(r.username)} | ${cell(r.url)} |`));
  lines.push("", `\u5171 ${items.length} \u6761\u3002`, "");
  return lines.join("\n");
}
function requestOnce(target, method, headers, body, timeoutMs, limit, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88"));
      return;
    }
    let settled = false;
    const lib = target.protocol === "https:" ? https : http;
    const reqHeaders = { ...headers };
    if (body) reqHeaders["Content-Length"] = String(body.length);
    const cleanup = () => signal?.removeEventListener("abort", onAbort);
    const fail = (e) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(e);
    };
    const succeed = (r) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(r);
    };
    function onAbort() {
      const err = new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88");
      try {
        req.destroy(err);
      } catch {
      }
      fail(err);
    }
    const req = lib.request(
      {
        protocol: target.protocol,
        hostname: target.hostname.replace(/^\[|\]$/g, ""),
        port: target.port || void 0,
        path: target.pathname + target.search,
        method,
        headers: reqHeaders,
        timeout: timeoutMs
      },
      (res) => {
        const status = res.statusCode || 0;
        const rawHeaders = res.rawHeaders || [];
        const outHeaders = [];
        for (let i = 0; i + 1 < rawHeaders.length; i += 2) outHeaders.push([rawHeaders[i], rawHeaders[i + 1]]);
        const chunks = [];
        let total = 0;
        let truncated = false;
        let finished = false;
        const finish = () => {
          if (finished) return;
          finished = true;
          succeed({ status, headers: outHeaders, raw: Buffer.concat(chunks), truncated });
        };
        res.on("data", (d) => {
          if (total + d.length > limit) {
            const keep = Math.max(0, limit - total);
            if (keep > 0) chunks.push(d.subarray(0, keep));
            total = limit + 1;
            truncated = true;
            res.destroy();
            finish();
            return;
          }
          total += d.length;
          chunks.push(d);
        });
        res.on("end", finish);
        res.on("aborted", () => {
          if (truncated) finish();
          else fail(new Error("HTTP \u54CD\u5E94\u88AB\u4E2D\u6B62\uFF08\u8FDE\u63A5\u63D0\u524D\u5173\u95ED\uFF09"));
        });
        res.on("close", () => {
          if (!finished && !res.complete) {
            if (truncated) finish();
            else fail(new Error("HTTP \u54CD\u5E94\u4E0D\u5B8C\u6574\uFF08\u8FDE\u63A5\u63D0\u524D\u5173\u95ED\uFF09"));
          }
        });
        res.on("error", (e) => {
          if (truncated) finish();
          else fail(e);
        });
      }
    );
    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) onAbort();
    req.on("timeout", () => req.destroy(new Error("\u8BF7\u6C42\u8D85\u65F6")));
    req.on("error", (e) => fail(e));
    if (body) req.write(body);
    req.end();
  });
}
var HttpFetchError = class extends Error {
};
async function performHttp(opts) {
  let current = opts.url;
  let method = opts.method;
  let body = opts.body;
  let headers = { ...opts.headers };
  for (let redirects = 0; ; redirects++) {
    if (opts.signal?.aborted) throw new Error("\u8BF7\u6C42\u5DF2\u53D6\u6D88");
    const r = await requestOnce(current, method, headers, body, opts.timeoutMs, opts.limit, opts.signal);
    if (!opts.follow || ![301, 302, 303, 307, 308].includes(r.status)) return r;
    const location = r.headers.find(([k]) => k.toLowerCase() === "location")?.[1];
    if (!location) return r;
    if (redirects >= 10) throw new HttpFetchError("\u91CD\u5B9A\u5411\u6B21\u6570\u8FC7\u591A");
    let next;
    try {
      next = new URL(location, current);
    } catch {
      throw new HttpFetchError("\u91CD\u5B9A\u5411\u76EE\u6807\u65E0\u6CD5\u89E3\u6790");
    }
    if (next.protocol !== "http:" && next.protocol !== "https:") {
      throw new HttpFetchError("\u91CD\u5B9A\u5411\u5230\u975E http/https \u76EE\u6807\u88AB\u62D2\u7EDD");
    }
    const newHost = normHost(next.hostname);
    if (!newHost || newHost !== normHost(current.hostname)) {
      throw new HttpFetchError(`\u8DE8\u4E3B\u673A\u91CD\u5B9A\u5411\u88AB\u62D2\u7EDD\uFF08${newHost || "\u672A\u77E5\u4E3B\u673A"}\uFF09`);
    }
    if (current.protocol === "https:" && next.protocol === "http:") {
      throw new HttpFetchError("HTTPS \u5230 HTTP \u7684\u964D\u7EA7\u91CD\u5B9A\u5411\u88AB\u62D2\u7EDD");
    }
    if (r.status === 303 || (r.status === 301 || r.status === 302) && method !== "GET" && method !== "HEAD") {
      method = "GET";
      body = null;
      delete headers["Content-Length"];
      delete headers["Content-Type"];
      delete headers["content-length"];
      delete headers["content-type"];
    }
    current = next;
  }
}
function createBrokerServer(broker, shutdown) {
  return http.createServer((req, res) => {
    void handle(broker, req, res, shutdown).catch((e) => {
      try {
        send(res, 500, { error: errorText(e) });
      } catch {
      }
    });
  });
}
async function handle(broker, req, res, shutdown) {
  const b = broker;
  const requestAbort = new AbortController();
  const signal = requestAbort.signal;
  res.on("close", () => {
    if (!res.writableEnded) requestAbort.abort();
  });
  if (req.headers.origin) {
    send(res, 403, { error: "\u62D2\u7EDD\u6765\u81EA\u6D4F\u89C8\u5668\u7684\u8BF7\u6C42" });
    return;
  }
  const hostHeader = String(req.headers.host || "").toLowerCase();
  if (hostHeader && !hostHeader.startsWith("127.0.0.1") && !hostHeader.startsWith("localhost")) {
    send(res, 403, { error: "Host \u4E0D\u88AB\u5141\u8BB8" });
    return;
  }
  const auth = String(req.headers.authorization || "");
  if (!auth.startsWith("Bearer ") || !timingSafeEqual(auth.slice(7), b.token)) {
    send(res, 401, { error: "\u9274\u6743\u5931\u8D25" });
    return;
  }
  let u;
  try {
    u = new URL(req.url || "/", "http://127.0.0.1");
  } catch {
    send(res, 400, { error: "URL \u975E\u6CD5" });
    return;
  }
  const pathname = u.pathname;
  if (!["/health", "/approvals", "/policy"].includes(pathname)) b.touch();
  const needUnlocked = () => {
    if (b.vault.isLocked()) {
      send(res, 423, { error: "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A\uFF1A\u8BF7\u5728 DSH \u4FA7\u680F\u300C\u51ED\u8BC1\u6865\u300D\u9762\u677F\u89E3\u9501\uFF08\u6216\u8FD0\u884C kp unlock\uFF09" });
      return false;
    }
    return true;
  };
  const writeGuard = () => {
    if (b.cfg?.write?.enabled === false) {
      send(res, 403, { error: "\u5199\u5165\u5DF2\u7981\u7528\uFF08config.json \u7684 write.enabled=false\uFF09" });
      return false;
    }
    return true;
  };
  try {
    if (req.method === "GET") {
      if (!["/health", "/audit", "/approvals", "/policy"].includes(pathname) && !needUnlocked()) return;
      if (pathname === "/health") {
        const locked = b.vault.isLocked();
        const force = forceFlag(u.searchParams.get("count"));
        let n = null;
        if (!locked) {
          try {
            n = b.vault.entryCount();
            if (n === null || force) n = (await b.vault.listing(false, 0)).length;
          } catch (e) {
            send(res, 500, { ok: false, error: errorText(e) });
            return;
          }
        }
        const sessionLockMode = b.cfg?.security?.lock_mode === "dsh_session";
        let rememberedAt = null;
        if (!sessionLockMode) {
          try {
            rememberedAt = fs7.statSync(b.masterFile).mtimeMs / 1e3;
          } catch {
            rememberedAt = null;
          }
        }
        send(res, 200, {
          ok: true,
          version: VERSION,
          locked,
          entries: n,
          database: b.vault.db,
          database_exists: fs7.existsSync(b.vault.db),
          unlock: locked ? "locked" : b.vault.pw === null ? "key-file" : "master-password(memory)",
          remembered: !sessionLockMode && fs7.existsSync(b.masterFile),
          remembered_at: rememberedAt,
          unlocked_at: b.vault.unlockedAt || null,
          uptime_sec: Math.floor(Date.now() / 1e3 - b.started),
          port: b.port,
          idle_lock_minutes: Number(b.cfg?.security?.idle_lock_minutes || 0),
          lock_mode: sessionLockMode ? "dsh_session" : "standard",
          managed: b.owner.managed === true,
          owner_pid: b.owner.managed && b.owner.pid ? b.owner.pid : null,
          last_activity_sec: Math.round((b.lastActivity !== void 0 ? nowMono(b) - b.lastActivity : 0) * 10) / 10
        });
        return;
      }
      if (pathname === "/policy") {
        send(res, 200, { ok: true, ...b.settingsSnapshot() });
        return;
      }
      if (pathname === "/totp") {
        const entry = String(u.searchParams.get("entry") || "").trim();
        if (!entry) {
          send(res, 400, { error: "\u7F3A\u5C11 entry" });
          return;
        }
        try {
          const result = await b.vault.totp(entry);
          b.audit({ action: "totp", entry });
          send(res, 200, { entry, ...result });
        } catch (e) {
          if (e instanceof ValidationError) send(res, 400, { error: errorText(e) });
          else if (e instanceof NotFoundError) send(res, 404, { error: errorText(e) });
          else if (e instanceof VaultLockedError) send(res, 423, { error: errorText(e) });
          else send(res, 500, { error: errorText(e) });
        }
        return;
      }
      if (pathname === "/audit") {
        const tail = Math.max(1, Math.min(intParam(u.searchParams.get("tail") || "20", 20) || 20, 1e3));
        const actionFilter = String(u.searchParams.get("action") || "").trim().toLowerCase();
        const entryFilter = String(u.searchParams.get("entry") || "").trim().toLowerCase();
        const items = [];
        try {
          const lines = fs7.readFileSync(b.auditLog.auditFile, "utf8").split(/\r?\n/);
          const matching = [];
          for (const ln of lines) {
            if (!ln) continue;
            let rec;
            try {
              rec = JSON.parse(ln);
            } catch {
              continue;
            }
            if (actionFilter && String(rec.action || "").toLowerCase() !== actionFilter) continue;
            if (entryFilter && !String(rec.entry || "").toLowerCase().includes(entryFilter)) continue;
            matching.push(rec);
          }
          items.push(...matching.slice(-tail));
        } catch {
        }
        send(res, 200, { count: items.length, items });
        return;
      }
      if (pathname === "/approvals") {
        const items = b.listApprovals();
        send(res, 200, {
          count: items.length,
          items,
          history: b.listApprovalHistory(),
          grants: b.listGrants()
        });
        return;
      }
      if (pathname === "/attachments") {
        const entry = String(u.searchParams.get("entry") || "").trim();
        if (!entry) {
          send(res, 400, { error: "\u7F3A\u5C11 entry" });
          return;
        }
        try {
          const items = await b.vault.attachments(entry);
          send(res, 200, { entry, count: items.length, items });
        } catch (e) {
          send(res, e instanceof NotFoundError ? 404 : 500, { error: errorText(e) });
        }
        return;
      }
      if (pathname === "/ssh-list") {
        try {
          send(res, 200, await b.vault.sshList(signal));
        } catch (e) {
          send(res, e instanceof VaultLockedError ? 423 : 500, { error: errorText(e) });
        }
        return;
      }
      if (pathname === "/list" || pathname === "/search") {
        const kw = String(u.searchParams.get("q") || "").trim().toLowerCase();
        const fresh = forceFlag(u.searchParams.get("fresh"));
        let items;
        try {
          items = await b.vault.listing(false, fresh ? 0 : 300);
        } catch (e) {
          send(res, 500, { error: errorText(e) });
          return;
        }
        if (pathname === "/search" && kw) {
          items = items.filter(
            (r) => `${r.path} ${r.title} ${r.username} ${r.url}`.toLowerCase().includes(kw)
          );
        }
        try {
          items = await b.describeItems(items);
        } catch {
        }
        b.audit({ action: pathname.slice(1), q: kw, n: items.length, notes: false });
        send(res, 200, { count: items.length, items });
        return;
      }
      send(res, 404, { error: `\u672A\u77E5\u8DEF\u5F84 ${pathname}` });
      return;
    }
    if (req.method !== "POST") {
      send(res, 405, { error: "method not allowed" });
      return;
    }
    const body = await readBody(req);
    const noUnlock = [
      "/unlock",
      "/lock",
      "/forget",
      "/shutdown",
      "/audit/verify",
      "/approvals/decide",
      "/reload",
      "/policy",
      "/grants/revoke",
      "/database"
    ];
    if (!noUnlock.includes(pathname) && !needUnlocked()) return;
    if (pathname === "/policy") {
      try {
        const result = await b.updateSettings(body, loadConfig);
        const changed = {};
        for (const sec of ["policy", "security"]) {
          changed[sec] = {};
          for (const k of [
            "host_enforcement",
            "approve_unknown_hosts",
            "approval_mode",
            "idle_lock_minutes",
            "lock_on_lock_screen",
            "lock_on_resume",
            "lock_mode"
          ]) {
            if (result[sec] && k in result[sec]) changed[sec][k] = result[sec][k];
          }
        }
        b.audit({ action: "policy-save", ok: true, changed });
        send(res, 200, result);
      } catch (e) {
        b.audit({ action: "policy-save", ok: false, error: errorText(e) });
        send(res, 400, { ok: false, error: errorText(e) });
      }
      return;
    }
    if (pathname === "/database") {
      try {
        const result = await b.setDatabase(String(body.database ?? ""), loadConfig);
        send(res, 200, result);
      } catch (e) {
        b.audit({ action: "database-set", ok: false, error: errorText(e) });
        send(res, e instanceof ValidationError ? 400 : 500, { ok: false, error: errorText(e) });
      }
      return;
    }
    if (pathname === "/grants/revoke") {
      const entry = String(body.entry || "").trim();
      const host = String(body.host || "").trim();
      const action = String(body.action || "").trim() || null;
      if (!entry || !host) {
        send(res, 400, { ok: false, error: "\u7F3A\u5C11 entry \u6216 host" });
        return;
      }
      const removed = b.revokeGrants(entry, host, action);
      send(res, 200, { ok: true, removed, grants: b.listGrants() });
      return;
    }
    if (pathname === "/reload") {
      try {
        const result = await b.reloadConfig(loadConfig);
        b.audit({ action: "reload", ok: true, vaultChanged: result.vaultChanged });
        send(res, 200, { ok: true, ...result });
      } catch (e) {
        b.audit({ action: "reload", ok: false, error: errorText(e) });
        send(res, 400, { ok: false, error: errorText(e) });
      }
      return;
    }
    if (pathname === "/approvals/decide") {
      const aid = String(body.id || "").trim();
      const choice = String(body.choice || "").trim().toLowerCase();
      const ok = b.decideApproval(aid, choice);
      b.audit({ action: "approve-decide", id: aid, choice, ok });
      if (ok) send(res, 200, { ok: true });
      else send(res, 404, { ok: false, error: "\u5BA1\u6279\u4E0D\u5B58\u5728\u3001\u5DF2\u5904\u7406\u6216 choice \u975E\u6CD5" });
      return;
    }
    if (pathname === "/unlock") {
      const pw = String(body.password || "");
      const sec = b.cfg?.security || {};
      const sessionMode = sec.lock_mode === "dsh_session";
      const requestedRemember = Boolean(body.remember);
      const remember = requestedRemember && !sessionMode;
      const now = Date.now() / 1e3;
      if (b.lockoutUntil && now < b.lockoutUntil) {
        send(res, 429, { error: `\u5C1D\u8BD5\u8FC7\u591A\uFF0C\u8BF7 ${Math.floor(b.lockoutUntil - now) + 1} \u79D2\u540E\u518D\u8BD5` });
        return;
      }
      if (b.vault.isLocked() || remember) {
        if (!pw) {
          send(res, 400, { error: "\u7F3A\u5C11 password" });
          return;
        }
        try {
          await b.vault.doUnlock(pw, remember);
        } catch {
          b.unlockFailures++;
          const maxa = Math.floor(Number(sec.unlock_max_attempts ?? 5) || 5);
          if (b.unlockFailures >= maxa) {
            b.lockoutUntil = Date.now() / 1e3 + Math.floor(Number(sec.unlock_lockout_sec ?? 60) || 60);
            b.unlockFailures = 0;
          }
          b.audit({ action: "unlock", ok: false });
          send(res, 401, { error: "\u4E3B\u5BC6\u7801\u9519\u8BEF\u6216\u51ED\u8BC1\u5E93\u65E0\u6CD5\u89E3\u9501" });
          return;
        }
        b.unlockFailures = 0;
        b.lockoutUntil = 0;
      }
      let remembered = false;
      if (remember && pw) {
        try {
          await b.rememberPassword(pw);
          remembered = true;
        } catch (e) {
          b.audit({ action: "remember", ok: false, error: errorText(e) });
          send(res, 500, { error: `\u89E3\u9501\u6210\u529F\uFF0C\u4F46\u8BB0\u4F4F\u4E3B\u5BC6\u7801\u5931\u8D25\uFF1A${errorText(e)}` });
          return;
        }
      }
      b.audit({ action: remember ? "unlock+remember" : "unlock", ok: true });
      send(res, 200, {
        ok: true,
        locked: b.vault.isLocked(),
        remembered: sessionMode ? false : remembered || fs7.existsSync(b.masterFile),
        remember_ignored: sessionMode && requestedRemember
      });
      return;
    }
    if (pathname === "/lock") {
      const changed = b.vault.lock();
      b.grants.clear();
      b.denyAllApprovals();
      b.audit({ action: "lock", changed });
      send(res, 200, {
        ok: true,
        locked: b.vault.isLocked(),
        note: changed ? "" : "\u5BC6\u94A5\u6587\u4EF6\u5E93\uFF08--no-password\uFF09\u6CA1\u6709\u53EF\u9501\u7684\u79D8\u5BC6"
      });
      return;
    }
    if (pathname === "/forget") {
      try {
        if (fs7.existsSync(b.masterFile)) fs7.unlinkSync(b.masterFile);
      } catch (e) {
        send(res, 500, { error: errorText(e) });
        return;
      }
      b.audit({ action: "forget" });
      send(res, 200, { ok: true, remembered: false });
      return;
    }
    if (pathname === "/audit/verify") {
      const result = verifyAudit(b.auditLog.auditFile);
      b.audit({ action: "audit-verify", ok: result.ok });
      send(res, 200, result);
      return;
    }
    if (pathname === "/exec") {
      const entry = String(body.entry || "").trim();
      const argv = body.argv || [];
      const useStdin = Boolean(body.stdin_secret);
      if (!entry) {
        send(res, 400, { error: "\u7F3A\u5C11 entry" });
        return;
      }
      if (entry.startsWith("-")) {
        send(res, 400, { error: "entry \u975E\u6CD5" });
        return;
      }
      if (!Array.isArray(argv) || !argv.every((a) => typeof a === "string")) {
        send(res, 400, { error: "argv \u5FC5\u987B\u662F\u5B57\u7B26\u4E32\u6570\u7EC4" });
        return;
      }
      const problem = validateArgv(b.cfg, argv);
      if (problem) {
        b.audit({ action: "exec", entry, argv, blocked: problem });
        send(res, 403, { error: problem });
        return;
      }
      const [destinations, destError] = extractDestinationsStrict(argv);
      if (destError) {
        b.audit({ action: "exec", entry, argv, blocked: destError });
        send(res, 403, { error: destError });
        return;
      }
      const pol = b.cfg?.policy || {};
      const enforcing = Boolean(pol.approve_unknown_hosts) || pol.host_enforcement === "enforce";
      const prog = progKey(argv[0]);
      if (!destinations.length && (enforcing || prog === "curl")) {
        const why = `\u65E0\u6CD5\u4ECE ${prog} \u7684\u53C2\u6570\u786E\u5B9A\u76EE\u6807\u4E3B\u673A\uFF0C\u6309 fail-closed \u62D2\u7EDD`;
        b.audit({ action: "exec", entry, argv, blocked: why });
        send(res, 403, { error: why });
        return;
      }
      const vaultRef = b.vault;
      const epoch = vaultRef.epoch;
      for (const dest of destinations) {
        const [allowed, why] = await b.authorizeHost(entry, dest, "exec", argv.join(" ").slice(0, 400), signal);
        if (!allowed) {
          if (signal.aborted) return;
          b.audit({ action: "exec", entry, argv, blocked: why });
          send(res, lockedDenial(why) ? 423 : 403, { error: why });
          return;
        }
      }
      if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
        if (!signal.aborted) send(res, 423, { error: "\u51ED\u8BC1\u5E93\u5728\u6388\u6743\u6216\u6267\u884C\u524D\u5DF2\u9501\u5B9A/\u6362\u5E93" });
        return;
      }
      const timeout = Math.floor(Number(b.cfg?.exec?.timeout_sec ?? 60) || 60);
      try {
        const r = await vaultRef.runWithSecret(entry, argv, useStdin, timeout, signal);
        if (signal.aborted) return;
        if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
          b.audit({ action: "exec", entry, argv, error: "\u51ED\u8BC1\u5E93\u5728\u6267\u884C\u671F\u95F4\u5DF2\u9501\u5B9A/\u6362\u5E93\uFF0C\u7ED3\u679C\u5DF2\u4E22\u5F03" });
          send(res, 423, { error: "\u51ED\u8BC1\u5E93\u5728\u6267\u884C\u671F\u95F4\u5DF2\u9501\u5B9A/\u6362\u5E93\uFF0C\u7ED3\u679C\u5DF2\u4E22\u5F03" });
          return;
        }
        const out = redactAll(r.stdout, r.sensitive);
        const err = redactAll(r.stderr, r.sensitive);
        b.audit({ action: "exec", entry, argv, rc: r.rc, out_len: out.length, err_len: err.length });
        send(res, 200, { rc: r.rc, stdout: out, stderr: err });
      } catch (e) {
        if (signal.aborted) return;
        if (e instanceof NotFoundError) {
          b.audit({ action: "exec", entry, argv, error: errorText(e) });
          send(res, 404, { error: `\u6761\u76EE\u4E0D\u5B58\u5728\u6216\u65E0\u5BC6\u7801\u5B57\u6BB5: ${errorText(e)}` });
        } else if (e instanceof VaultLockedError) {
          send(res, 423, { error: errorText(e) });
        } else if (e instanceof ValidationError) {
          send(res, 400, { error: errorText(e) });
        } else {
          b.audit({ action: "exec", entry, argv, error: errorText(e) });
          send(res, 500, { error: errorText(e) });
        }
      }
      return;
    }
    if (pathname === "/http") {
      const entry = String(body.entry || "").trim();
      const url = String(body.url || "").trim();
      const method = String(body.method || "GET").toUpperCase();
      if (!entry || !url) {
        send(res, 400, { error: "\u7F3A\u5C11 entry \u6216 url" });
        return;
      }
      if (entry.startsWith("-") || !/^https?:\/\//i.test(url) || !["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(method)) {
        send(res, 400, { error: "entry \u975E\u6CD5\uFF0C\u6216\u53EA\u652F\u6301 http/https URL \u4E0E\u5E38\u89C1 HTTP \u65B9\u6CD5" });
        return;
      }
      const host = urlHost(url);
      if (!host) {
        send(res, 400, { error: "URL \u89E3\u6790\u4E0D\u51FA\u4E3B\u673A" });
        return;
      }
      const [allowed, why] = await b.authorizeHost(entry, host, "http", `${method} ${url}`, signal);
      if (!allowed) {
        if (signal.aborted) return;
        b.audit({ action: "http", entry, method, host, blocked: why });
        send(res, lockedDenial(why) ? 423 : 403, { error: why });
        return;
      }
      const vaultRef = b.vault;
      const epoch = vaultRef.epoch;
      if (vaultRef.isLocked()) {
        send(res, 423, { error: "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A\uFF1A\u8BF7\u5728 DSH \u4FA7\u680F\u300C\u51ED\u8BC1\u6865\u300D\u9762\u677F\u89E3\u9501\uFF08\u6216\u8FD0\u884C kp unlock\uFF09" });
        return;
      }
      let secret;
      try {
        secret = await vaultRef.secret(entry, signal);
      } catch (e) {
        if (signal.aborted) return;
        if (e instanceof NotFoundError) send(res, 404, { error: `\u6761\u76EE\u4E0D\u5B58\u5728\u6216\u65E0\u5BC6\u7801\u5B57\u6BB5: ${errorText(e)}` });
        else if (e instanceof VaultLockedError) send(res, 423, { error: errorText(e) });
        else send(res, 500, { error: errorText(e) });
        return;
      }
      if (signal.aborted) return;
      if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
        send(res, 423, { error: "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A" });
        return;
      }
      let username = "";
      try {
        username = String((await vaultRef.findItem(entry))?.username || "");
      } catch {
        username = "";
      }
      if (signal.aborted) return;
      if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
        send(res, 423, { error: "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A" });
        return;
      }
      const sensitive = [secret];
      const headers = {};
      const rawHeaders = body.headers ?? {};
      if (!rawHeaders || typeof rawHeaders !== "object" || Array.isArray(rawHeaders)) {
        send(res, 400, { error: "headers \u5FC5\u987B\u662F\u5BF9\u8C61" });
        return;
      }
      for (const [k, v] of Object.entries(rawHeaders)) {
        headers[String(k)] = String(v).replaceAll("{secret}", secret).replaceAll("{username}", username);
      }
      const auth2 = String(body.auth || "none").toLowerCase();
      if (!["none", "bearer", "basic"].includes(auth2)) {
        send(res, 400, { error: "auth \u53EA\u80FD\u662F none / bearer / basic" });
        return;
      }
      if (auth2 === "bearer") headers.Authorization = "Bearer " + secret;
      else if (auth2 === "basic") {
        const token = Buffer.from(`${username}:${secret}`, "utf8").toString("base64");
        headers.Authorization = "Basic " + token;
        sensitive.push(token);
      }
      let dataBytes = null;
      if (body.body !== void 0 && body.body !== null) {
        if (body.body_base64) {
          const b64 = String(body.body);
          if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
            send(res, 400, { error: "body_base64 \u4E0D\u662F\u5408\u6CD5 base64" });
            return;
          }
          dataBytes = Buffer.from(b64, "base64");
          sensitive.push(b64.trim());
        } else {
          const text = String(body.body).replaceAll("{secret}", secret).replaceAll("{username}", username);
          dataBytes = Buffer.from(text, "utf8");
        }
      }
      const hcfg = b.cfg?.http || {};
      let timeoutSec = Number(body.timeout_sec ?? hcfg.timeout_sec ?? 60);
      if (!Number.isFinite(timeoutSec)) timeoutSec = 60;
      timeoutSec = Math.max(1, Math.min(timeoutSec, 300));
      const limit = Math.floor(Number(hcfg.max_response_bytes ?? 2e6) || 2e6);
      const follow = Boolean(body.follow_redirects);
      const op = vaultRef.beginOperation();
      const forwardAbort = () => op.abort();
      if (signal.aborted) op.abort();
      else signal.addEventListener("abort", forwardAbort, { once: true });
      try {
        const result = await performHttp({
          url: new URL(url),
          method,
          headers,
          body: dataBytes,
          timeoutMs: timeoutSec * 1e3,
          limit,
          follow,
          signal: op.signal
        });
        if (signal.aborted) return;
        if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
          b.audit({ action: "http", entry, method, host, error: "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A\uFF08\u8BF7\u6C42\u5DF2\u4E2D\u6B62\uFF09" });
          send(res, 423, { error: "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A" });
          return;
        }
        let ctype = "";
        for (const [k, v] of result.headers) if (k.toLowerCase() === "content-type") ctype = v;
        const m = /charset=([\w-]+)/i.exec(ctype);
        const charset = (m ? m[1] : "utf-8").toLowerCase();
        let textOut;
        try {
          textOut = new TextDecoder(charset).decode(result.raw);
        } catch {
          textOut = result.raw.toString("utf8");
        }
        textOut = redactAll(textOut, sensitive);
        const headersOut = result.headers.map(([k, v]) => [k, redactAll(v, sensitive)]);
        b.audit({
          action: "http",
          entry,
          method,
          host,
          status: result.status,
          out_len: textOut.length,
          truncated: result.truncated
        });
        send(res, 200, {
          ok: true,
          status: result.status,
          headers: headersOut,
          body: textOut,
          truncated: result.truncated
        });
      } catch (e) {
        if (signal.aborted) return;
        if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
          b.audit({ action: "http", entry, method, host, error: "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A\uFF08\u8BF7\u6C42\u5DF2\u4E2D\u6B62\uFF09" });
          send(res, 423, { error: "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A" });
          return;
        }
        b.audit({ action: "http", entry, method, host, error: errorText(e) });
        send(res, 502, { error: `\u8BF7\u6C42\u5931\u8D25: ${errorText(e)}` });
      } finally {
        signal.removeEventListener("abort", forwardAbort);
        vaultRef.endOperation(op);
      }
      return;
    }
    if (pathname === "/secret") {
      const entry = String(body.entry || "").trim();
      const consumer = String(body.consumer || "").trim().slice(0, 80) || "unknown";
      const connection = String(body.connection || "").trim().slice(0, 120);
      const host = String(body.host || "").trim().slice(0, 200);
      const blockedAudit = (why) => {
        b.audit({ action: "secret-release", entry, consumer, connection, host, ok: false, error: why });
      };
      if (b.cfg?.security?.allow_secret_release === false) {
        blockedAudit("disabled");
        send(res, 403, { error: "\u51ED\u8BC1\u5BC6\u7801\u91CA\u653E\u5DF2\u88AB\u7981\u7528\uFF08config.json security.allow_secret_release=false\uFF09" });
        return;
      }
      if (!entry || entry.startsWith("-")) {
        send(res, 400, { error: "\u7F3A\u5C11\u6216\u975E\u6CD5 entry" });
        return;
      }
      const allowRaw = b.cfg?.security?.secret_release_entries;
      const allowList = Array.isArray(allowRaw) ? allowRaw.filter((x) => typeof x === "string").map((x) => x.trim()).filter(Boolean) : [];
      if (!allowList.includes(entry)) {
        blockedAudit("not-allowlisted");
        send(res, 403, {
          error: "\u8BE5\u6761\u76EE\u672A\u5141\u8BB8\u91CA\u653E\u5BC6\u7801\uFF1A\u8BF7\u628A\u6761\u76EE\u540D/\u8DEF\u5F84\u52A0\u5165 config.json \u7684 security.secret_release_entries \u767D\u540D\u5355\uFF08\u9ED8\u8BA4\u7A7A = \u5168\u90E8\u62D2\u7EDD\uFF09"
        });
        return;
      }
      const vaultRef = b.vault;
      const epoch = vaultRef.epoch;
      try {
        const secret = await vaultRef.secret(entry, signal);
        if (signal.aborted) return;
        if (b.vault !== vaultRef || vaultRef.isLocked() || vaultRef.epoch !== epoch) {
          blockedAudit("locked");
          send(res, 423, { error: "\u51ED\u8BC1\u5E93\u5DF2\u9501\u5B9A" });
          return;
        }
        const audited = b.audit({ action: "secret-release", entry, consumer, connection, host, ok: true });
        if (audited === false) {
          send(res, 500, { error: "\u5BA1\u8BA1\u65E5\u5FD7\u5199\u5165\u5931\u8D25\uFF0C\u5DF2\u62D2\u7EDD\u91CA\u653E\u5BC6\u7801\uFF08fail-closed\uFF09" });
          return;
        }
        res.setHeader("Cache-Control", "no-store");
        send(res, 200, { ok: true, entry, password: secret });
      } catch (e) {
        if (signal.aborted) return;
        if (e instanceof NotFoundError) {
          blockedAudit("not-found");
          send(res, 404, { error: `\u6761\u76EE\u4E0D\u5B58\u5728\u6216\u65E0\u5BC6\u7801\u5B57\u6BB5: ${errorText(e)}` });
        } else if (e instanceof VaultLockedError) {
          blockedAudit("locked");
          send(res, 423, { error: errorText(e) });
        } else if (e instanceof ValidationError) {
          blockedAudit("invalid");
          send(res, 400, { error: errorText(e) });
        } else {
          blockedAudit("error");
          send(res, 500, { error: errorText(e) });
        }
      }
      return;
    }
    if (pathname === "/mkdir") {
      if (!writeGuard()) return;
      try {
        const result = await b.vault.mkdir(String(body.group || ""));
        b.audit({ action: "mkdir", group: result.group, created: result.created });
        send(res, 200, result);
      } catch (e) {
        send(res, e instanceof ValidationError ? 400 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/add") {
      if (!writeGuard()) return;
      try {
        const result = await b.vault.addEntry({
          group: String(body.group || ""),
          title: String(body.title || ""),
          username: String(body.username || ""),
          password: body.password || null,
          url: String(body.url || ""),
          notes: String(body.notes || "")
        });
        b.audit({ action: "add", path: result.path });
        send(res, 200, result);
      } catch (e) {
        send(res, e instanceof ValidationError ? 400 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/edit") {
      if (!writeGuard()) return;
      const entry = String(body.entry || "").trim();
      if (!entry) {
        send(res, 400, { error: "\u7F3A\u5C11 entry" });
        return;
      }
      const fields = {};
      for (const k of ["title", "username", "url", "notes"]) if (k in body) fields[k] = String(body[k]);
      if (body.password) fields.password = String(body.password);
      try {
        const result = await b.vault.editEntry(entry, fields);
        b.audit({ action: "edit", entry, fields: Object.keys(fields).sort() });
        send(res, 200, result);
      } catch (e) {
        send(res, e instanceof ValidationError ? 400 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/attach") {
      if (!writeGuard()) return;
      const entry = String(body.entry || "").trim();
      const src = String(body.path || "").trim();
      if (!entry || !src) {
        send(res, 400, { error: "\u7F3A\u5C11 entry \u6216 path" });
        return;
      }
      try {
        const result = await b.vault.attach(entry, src, body.name);
        b.audit({ action: "attach", entry, attachment: result.attachment, bytes: result.bytes });
        send(res, 200, result);
      } catch (e) {
        send(res, e instanceof ValidationError ? 400 : e instanceof NotFoundError ? 404 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/ssh-load") {
      const entry = String(body.entry || "").trim();
      const att = body.attachment || null;
      if (!entry || entry.startsWith("-")) {
        send(res, 400, { error: "\u7F3A\u5C11\u6216\u975E\u6CD5 entry" });
        return;
      }
      try {
        const result = await b.vault.sshLoad(entry, att, signal);
        if (signal.aborted) return;
        b.audit({ action: "ssh-load", entry, attachment: result.attachment, total: result.total });
        send(res, 200, result);
      } catch (e) {
        if (signal.aborted) return;
        b.audit({ action: "ssh-load", entry, error: errorText(e) });
        send(res, e instanceof NotFoundError ? 404 : e instanceof VaultLockedError ? 423 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/ssh-clear") {
      try {
        const result = await b.vault.sshClear(signal);
        if (signal.aborted) return;
        b.audit({ action: "ssh-clear", rc: result.rc });
        send(res, 200, result);
      } catch (e) {
        if (signal.aborted) return;
        send(res, e instanceof VaultLockedError ? 423 : 500, { error: errorText(e) });
      }
      return;
    }
    if (pathname === "/shutdown") {
      b.audit({ action: "shutdown", port: b.port });
      send(res, 200, { ok: true, msg: "broker \u6B63\u5728\u9000\u51FA" });
      if (shutdown) setTimeout(() => shutdown(), 30).unref?.();
      return;
    }
    if (pathname === "/index") {
      const indexFile = String(b.cfg?.index_file || "");
      if (!indexFile || !path7.basename(indexFile)) {
        send(res, 400, { error: "\u914D\u7F6E\u91CC\u6CA1\u6709 index_file" });
        return;
      }
      try {
        const items = await b.vault.listing(false, 0);
        const md = renderIndex(items, b.vault.db);
        fs7.mkdirSync(path7.dirname(indexFile), { recursive: true });
        fs7.writeFileSync(indexFile, md, "utf8");
        b.audit({ action: "index", file: indexFile, n: items.length });
        send(res, 200, { ok: true, file: indexFile, count: items.length });
      } catch (e) {
        send(res, 500, { error: `\u5199\u5165\u5931\u8D25: ${errorText(e)}` });
      }
      return;
    }
    send(res, 404, { error: `\u672A\u77E5\u8DEF\u5F84 ${pathname}` });
  } catch (e) {
    send(res, 500, { error: errorText(e) });
  }
}
function nowMono(b) {
  return Number(process.hrtime.bigint()) / 1e9;
}

// src/broker/main.ts
function parseArgs(argv) {
  const out = { noPassword: false, passwordStdin: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} \u7F3A\u5C11\u503C`);
      return argv[++i];
    };
    if (a === "--config") out.config = next();
    else if (a === "--state-dir") out.stateDir = next();
    else if (a === "--database") out.database = next();
    else if (a === "--port") out.port = Number(next());
    else if (a === "--key-file") out.keyFile = next();
    else if (a === "--no-password") out.noPassword = true;
    else if (a === "--password-stdin") out.passwordStdin = true;
    else if (a === "-h" || a === "--help") {
      console.log("\u7528\u6CD5: node lib/broker.js [--config config.json] [--port N] [--database path] [--key-file path] [--no-password] [--password-stdin]");
      process.exit(0);
    } else {
      throw new Error(`\u672A\u77E5\u53C2\u6570: ${a}`);
    }
  }
  if (out.port !== void 0 && (!Number.isInteger(out.port) || out.port <= 0 || out.port > 65535)) {
    throw new Error("--port \u975E\u6CD5");
  }
  return out;
}
function firstStdinLine() {
  return new Promise((resolve) => {
    const rl = readline2.createInterface({ input: process.stdin, crlfDelay: Infinity });
    let done = false;
    rl.once("line", (line) => {
      if (done) return;
      done = true;
      rl.close();
      resolve(line.replace(/[\r\n]+$/, ""));
    });
    rl.once("close", () => {
      if (!done) resolve("");
    });
  });
}
function ensureToken(stateDir) {
  fs8.mkdirSync(stateDir, { recursive: true });
  const tokenFile = path8.join(stateDir, "token");
  try {
    const current = fs8.readFileSync(tokenFile, "utf8").trim();
    if (current) return current;
  } catch {
  }
  const token = crypto5.randomBytes(32).toString("base64url");
  fs8.writeFileSync(tokenFile, token, { encoding: "utf8", mode: 384 });
  try {
    fs8.chmodSync(tokenFile, 384);
  } catch {
  }
  return token;
}
async function main() {
  const args = parseArgs(process.argv.slice(2));
  const packageRoot = nodePackageRoot(import.meta.url);
  const resolved = resolveConfig({ explicitConfig: args.config, stateDir: args.stateDir, packageRoot });
  const auditStateDir = resolveStateDir(args.stateDir);
  const cfg = loadConfig(resolved.configPath);
  if (args.database) {
    cfg.database = args.database;
    cfg._database_override = args.database;
  }
  if (process.env.KP_HOST && process.env.KP_HOST.trim()) cfg.host = process.env.KP_HOST.trim();
  if (process.env.KP_PORT) {
    const envPort = Number(process.env.KP_PORT);
    if (!Number.isInteger(envPort) || envPort <= 0 || envPort > 65535) {
      console.error("KP_PORT \u975E\u6CD5\uFF08\u9700\u4E3A 1-65535 \u7684\u6574\u6570\uFF09");
      return 2;
    }
    cfg.port = envPort;
  }
  if (args.port) cfg.port = args.port;
  cfg._config_path = resolved.configPath;
  const unlockArgs = [];
  if (args.keyFile) unlockArgs.push("-k", args.keyFile);
  if (args.noPassword) unlockArgs.push("--no-password");
  let vault = new Vault(cfg, unlockArgs, null);
  const token = ensureToken(auditStateDir);
  const auditLog = new AuditLog(auditStateDir);
  const broker = new Broker(cfg, vault, token, auditLog, auditStateDir, desktopApprover);
  const managedByDsh = Boolean(process.env.KP_DSH_OWNED === "1" && process.channel);
  broker.owner = { managed: managedByDsh, pid: managedByDsh ? process.ppid : null };
  let unlockedMsg = "";
  let backgroundUnlock = false;
  if (args.noPassword) {
    try {
      const items = await vault.listing(false, 0);
      unlockedMsg = `\u89E3\u9501\u6210\u529F\uFF0C\u5171 ${items.length} \u4E2A\u6761\u76EE\uFF08\u5BC6\u94A5\u6587\u4EF6\u5E93\uFF09\u3002`;
    } catch (e) {
      console.error(`\u89E3\u9501\u5931\u8D25: ${e?.message || e}`);
      return 3;
    }
  } else if (args.passwordStdin) {
    const master = await firstStdinLine();
    if (!master) {
      console.error("\u4E3B\u5BC6\u7801\u4E3A\u7A7A\uFF0C\u9000\u51FA\u3002");
      return 2;
    }
    try {
      await vault.doUnlock(master, true);
      const items = await vault.listing(false, 0);
      unlockedMsg = `\u89E3\u9501\u6210\u529F\uFF0C\u5171 ${items.length} \u4E2A\u6761\u76EE\u3002`;
    } catch (e) {
      console.error(`\u89E3\u9501\u5931\u8D25: ${e?.message || e}`);
      return 3;
    }
  } else {
    const masterFile = path8.join(auditStateDir, "master.dpapi");
    if (cfg.security?.lock_mode === "dsh_session") {
      try {
        if (fs8.existsSync(masterFile)) fs8.unlinkSync(masterFile);
      } catch {
      }
    }
    backgroundUnlock = cfg.security?.lock_mode !== "dsh_session" && cfg.security?.auto_unlock !== false && fs8.existsSync(masterFile);
    unlockedMsg = backgroundUnlock ? "broker \u5DF2\u542F\u52A8\uFF0C\u6B63\u5728\u7528\u5DF2\u8BB0\u4F4F\u7684\u4E3B\u5BC6\u7801\uFF08DPAPI\uFF09\u81EA\u52A8\u89E3\u9501\u2026" : "\u51ED\u8BC1\u5E93\u5904\u4E8E\u9501\u5B9A\u72B6\u6001\uFF1A\u5728 DSH \u4FA7\u680F\u300C\u51ED\u8BC1\u6865\u300D\u9762\u677F\u89E3\u9501\uFF0C\u6216\u8FD0\u884C kp unlock\u3002";
  }
  console.log(unlockedMsg);
  let watcher = null;
  const syncWatcher = () => {
    const want = broker.shouldWatchLockScreen();
    if (want && !watcher) {
      watcher = startDesktopLockWatcher(() => {
        try {
          broker.lockOnLockScreen();
        } catch {
        }
      });
    } else if (!want && watcher) {
      watcher.stop();
      watcher = null;
    }
  };
  broker.desktopProbe = null;
  broker.onConfigChanged = syncWatcher;
  syncWatcher();
  let server = null;
  let closing = false;
  const shutdown = () => {
    if (closing) return;
    closing = true;
    try {
      server?.close();
    } catch {
    }
    setTimeout(() => {
      try {
        server?.closeAllConnections?.();
      } catch {
      }
    }, 150).unref();
  };
  if (managedByDsh) {
    process.on("disconnect", () => {
      console.log("[kp-broker] DSH \u5BBF\u4E3B\u5DF2\u9000\u51FA\uFF08IPC \u65AD\u5F00\uFF09\uFF0Cbroker \u968F\u4E4B\u5173\u95ED");
      shutdown();
    });
  }
  server = createBrokerServer(broker, shutdown);
  const serverClosed = new Promise((resolve) => server.once("close", resolve));
  await new Promise((resolve, reject) => {
    const onErr = (e) => reject(e);
    server.once("error", onErr);
    server.listen(broker.port, broker.host, () => {
      server.off("error", onErr);
      resolve();
    });
  }).catch((e) => {
    console.error(`\u65E0\u6CD5\u76D1\u542C ${broker.host}:${broker.port}: ${e?.message || e}`);
    return void 0;
  });
  if (!server.listening) {
    syncWatcherStop();
    return 1;
  }
  function syncWatcherStop() {
    try {
      watcher?.stop();
    } catch {
    }
  }
  console.log(`\u76D1\u542C http://${broker.host}:${broker.port}  \uFF08Ctrl+C \u505C\u6B62\uFF09`);
  console.log(`\u5BA1\u8BA1\u65E5\u5FD7: ${auditLog.auditFile}`);
  console.log(`\u5BA2\u6237\u7AEF  : node lib/kp.js status`);
  broker.audit({ action: "start", db: cfg.database, entries: vault.entryCount(), port: broker.port, managed: managedByDsh });
  if (backgroundUnlock) {
    void (async () => {
      const startingVault = broker.vault;
      const startingEpoch = startingVault.epoch;
      const auto = await broker.tryAutoUnlock(null);
      if (auto.note) {
        if (auto.master !== null) console.log(auto.note);
        else console.error(auto.note);
      }
      if (!auto.master) return;
      if (broker.vault !== startingVault || startingVault.epoch !== startingEpoch || !broker.vault.isLocked()) {
        return;
      }
      try {
        await broker.vault.doUnlock(auto.master, true);
        const items = await broker.vault.listing(false, 0);
        broker.touch();
        console.log(`\u89E3\u9501\u6210\u529F\uFF0C\u5171 ${items.length} \u4E2A\u6761\u76EE\u3002`);
      } catch (e) {
        console.error(`[auto-unlock] \u5DF2\u4FDD\u5B58\u7684\u4E3B\u5BC6\u7801\u65E0\u6CD5\u89E3\u9501\uFF08\u53EF\u80FD\u6539\u8FC7\u4E3B\u5BC6\u7801\uFF09: ${e?.message || e}`);
      }
    })();
  }
  const heartbeat = setInterval(() => {
    try {
      broker.autoLockIfIdle();
      broker.checkSessionGuards();
    } catch {
    }
  }, 5e3);
  heartbeat.unref();
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  await serverClosed;
  clearInterval(heartbeat);
  syncWatcherStop();
  broker.audit({ action: "stop", port: broker.port });
  if (managedByDsh) {
    try {
      process.disconnect?.();
    } catch {
    }
  }
  return 0;
}
var IS_MAIN = (() => {
  try {
    return path8.resolve(process.argv[1] || "") === path8.resolve(fileURLToPath2(import.meta.url));
  } catch {
    return false;
  }
})();
if (IS_MAIN) {
  main().then((code) => {
    process.exitCode = code;
  }).catch((e) => {
    console.error(`[kp-broker] \u542F\u52A8\u5931\u8D25: ${e?.stack || e}`);
    process.exitCode = 1;
  });
}
export {
  AuditLog,
  Broker,
  Vault,
  atomicWriteConfig,
  canonicalJson,
  createBrokerServer,
  dpapiEntropy,
  dpapiProtect,
  dpapiUnprotect,
  extractDestinationsStrict,
  loadConfig,
  normHost,
  parseExportXml,
  parseJsonRawNumbers,
  parseLs,
  redactAll,
  resolveConfig,
  runProcess,
  urlHost,
  validateArgv,
  validateVaultPath,
  verifyAudit
};
