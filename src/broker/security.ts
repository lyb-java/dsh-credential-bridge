// Host/destination parsing and command allowlist validation for cred_exec.
import path from "node:path";
import { domainToASCII } from "node:url";

export function progKey(value: unknown): string {
  let base = path.basename(String(value ?? "").trim()).toLowerCase();
  if (base.endsWith(".exe")) base = base.slice(0, -4);
  return base;
}

/** Validate a hostname/IP extracted from a URL; throw ValueError-equivalent. */
export function safeHostname(raw: string): string {
  let host = String(raw ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host.length > 253) throw new Error(`无法识别 URL 主机：${JSON.stringify(raw)}`);
  if (host.includes(":")) {
    if (!/^[0-9a-f:.]+$/.test(host)) throw new Error(`无法识别 IPv6 主机：${JSON.stringify(raw)}`);
    return host;
  }
  const ascii = domainToASCII(host);
  if (!ascii) throw new Error(`无法识别 URL 主机：${JSON.stringify(raw)}`);
  const lower = ascii.toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$/.test(lower)) {
    throw new Error(`无法识别 URL 主机：${JSON.stringify(raw)}`);
  }
  return lower;
}

const CURL_DENIED_LONG = new Set([
  "--location", "--location-trusted", "--follow", "--connect-to", "--resolve",
  "--unix-socket", "--abstract-unix-socket", "--preproxy", "--socks4", "--socks4a",
  "--socks5", "--socks5-hostname", "--proxy1.0", "--haproxy-protocol", "--proxy-http2",
]);
const CURL_DENIED_SHORT = new Set(["x", "L"]);

const CURL_VALUE_OPTIONS_LONG = new Set([
  "--abstract-unix-socket", "--alt-svc", "--aws-sigv4", "--cacert", "--capath", "--cert", "--cert-type",
  "--ciphers", "--connect-timeout", "--connect-to", "--continue-at", "--cookie", "--cookie-jar",
  "--create-file-mode", "--crlfile", "--curves", "--data", "--data-ascii", "--data-binary", "--data-raw",
  "--data-urlencode", "--delegation", "--dns-interface", "--dns-ipv4-addr", "--dns-ipv6-addr", "--dns-servers",
  "--doh-url", "--dump-header", "--ech", "--egd-file", "--engine", "--etag-compare", "--etag-save",
  "--expect100-timeout", "--form", "--form-string", "--ftp-account", "--ftp-alternative-to-user",
  "--ftp-method", "--ftp-port", "--ftp-ssl-ccc-mode", "--header", "--help", "--hostpubmd5", "--hsts",
  "--interface", "--keepalive-cnt", "--keepalive-time", "--key", "--key-type", "--krb", "--limit-rate",
  "--local-port", "--login-options", "--mail-auth", "--mail-from", "--mail-rcpt", "--max-filesize",
  "--max-redirs", "--max-time", "--netrc-file", "--noproxy", "--oauth2-bearer", "--output", "--output-dir",
  "--pass", "--pinnedpubkey", "--preproxy", "--proto", "--proto-default", "--proto-redir", "--proxy",
  "--proxy-cacert", "--proxy-capath", "--proxy-cert", "--proxy-cert-type", "--proxy-ciphers", "--proxy-crlfile",
  "--proxy-header", "--proxy-key", "--proxy-key-type", "--proxy-pass", "--proxy-service-name",
  "--proxy-ssl-auto-client-cert", "--proxy-tls13-ciphers", "--proxy-tlsauthtype", "--proxy-tlspassword",
  "--proxy-tlsuser", "--proxy-tlsv1", "--proxy-user", "--proxy1.0", "--publish-port", "--quote",
  "--random-file", "--range", "--referer", "--request", "--request-target", "--resolve", "--retry",
  "--retry-delay", "--retry-max-time", "--sasl-authzid", "--service-name", "--socks4", "--socks4a",
  "--socks5", "--socks5-gssapi-service", "--socks5-hostname", "--speed-limit", "--speed-time", "--stderr",
  "--telnet-option", "--tftp-blksize", "--time-cond", "--tls-max", "--tls13-ciphers", "--tlsauthtype",
  "--tlspassword", "--tlsuser", "--trace", "--trace-ascii", "--trace-config", "--unix-socket",
  "--upload-file", "--user", "--user-agent", "--variable", "--vlan-priority", "--write-out",
]);
const CURL_VALUE_OPTIONS_SHORT = new Set("AbcCdDeEFHKmoPQRtTuUwxXyYz".split(""));

/** Option characters in a curl short cluster, stopping at the first value-taking option. */
function curlShortOptionChars(cluster: string): string[] {
  const chars: string[] = [];
  for (const ch of cluster) {
    chars.push(ch);
    if (CURL_VALUE_OPTIONS_SHORT.has(ch)) break;
  }
  return chars;
}

// Code-level minimums: these can never be disabled by config. The template
// deny lists are additional layers, not the only line of defence.
const CURL_HARD_DENIED_LONG = new Set([...CURL_DENIED_LONG, "--config"]);
const CURL_HARD_DENIED_SHORT = new Set([...CURL_DENIED_SHORT, "K"]);

// Exact OpenSSH client option table (ssh(1), OpenSSH 9/10):
//   value options: B b c D E e F I i J L l m O o P p Q R S W w
//   flags:         4 6 A a C f G g K k M N n q s T t V v X x Y y
const SSH_VALUE_OPTIONS = new Set("BbcDEeFIiJLlmOoPpQRSWw".split(""));
const SSH_FLAG_OPTIONS = new Set("46AaCfGgKkMNnqsTtVvXxYy".split(""));
const SSH_HARD_DENIED_OPTION_CHARS = new Map<string, string>([
  ["J", "ssh 的跳板选项 -J/--jump 被禁止"],
  ["F", "ssh 的 -F 配置文件选项被禁止（可能通过 ProxyCommand 绕过目标策略）"],
  ["D", "ssh 的动态转发 -D 被禁止（可绕过目标主机策略）"],
  ["L", "ssh 的本地转发 -L 被禁止（可绕过目标主机策略）"],
  ["R", "ssh 的远程转发 -R 被禁止（可绕过目标主机策略）"],
]);
// `-o` is allow-listed rather than deny-listed: OpenSSH adds new directives
// (e.g. PKCS11Provider / SecurityKeyProvider can load a local library), so a
// blacklist can never be complete. Unknown keywords fail closed.
const SSH_SAFE_OPTION_KEYWORDS = new Set([
  "batchmode", "certificatefile", "challengeresponseauthentication", "ciphers",
  "compression", "compressionlevel", "connectionattempts", "connecttimeout",
  "globalknownhostsfile", "hashknownhosts", "hostkeyalgorithms", "identitiesonly",
  "identityfile", "kbdinteractiveauthentication", "kexalgorithms", "loglevel", "macs",
  "numberofpasswordprompts", "passwordauthentication", "port", "preferredauthentications",
  "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "pubkeyauthentication",
  "rekeylimit", "serveralivecountmax", "serveraliveinterval", "stricthostkeychecking",
  "tcpkeepalive", "updatehostkeys", "user", "userknownhostsfile",
]);
const SSH_HARD_DENIED_SUBSTRINGS = [
  "proxycommand", "localcommand", "permitlocalcommand", "knownhostscommand",
  "identityagent", "proxyjump", "localforward", "remoteforward", "dynamicforward",
];

interface SshParsed {
  hosts: string[];
  options: { name: string; value: string | null }[];
  error: string | null;
}

function sshDestinationHost(raw: string): string {
  return normHost(String(raw).replace(/^.*@/, ""));
}

function hostFromHostPort(raw: string): string | null {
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

function sshOptionKeyword(value: string): string | null {
  const m = /^\s*([A-Za-z][A-Za-z0-9]*)/.exec(value);
  return m ? m[1].toLowerCase() : null;
}

/**
 * Option-aware OpenSSH argv parser. It consumes exactly the documented
 * value-taking options (including attached values and short-flag clusters),
 * so a bind address (-B/-b) can never masquerade as the destination.
 */
function parseSshArgs(args: string[]): SshParsed {
  const hosts: string[] = [];
  const options: { name: string; value: string | null }[] = [];
  const add = (h: string) => {
    const n = normHost(h);
    if (n && !hosts.includes(n)) hosts.push(n);
  };
  let i = 0;
  while (i < args.length) {
    const a = args[i];
    if (a === "--") {
      const dest = args[i + 1];
      if (dest !== undefined) add(sshDestinationHost(dest));
      return { hosts, options, error: null };
    }
    if (a.startsWith("-") && a.length > 1) {
      for (let j = 1; j < a.length; j++) {
        const ch = a[j];
        if (SSH_VALUE_OPTIONS.has(ch)) {
          let value: string;
          if (j + 1 < a.length) {
            value = a.slice(j + 1);
          } else {
            i++;
            if (i >= args.length) return { hosts, options, error: `ssh 选项 -${ch} 缺少参数` };
            value = args[i];
          }
          options.push({ name: ch, value });
          if (ch === "W") {
            const h = hostFromHostPort(value);
            if (!h) return { hosts, options, error: `无法识别 ssh -W 目标：${JSON.stringify(value)}` };
            add(normHost(h));
          }
          break;
        }
        if (SSH_FLAG_OPTIONS.has(ch)) {
          options.push({ name: ch, value: null });
          continue;
        }
        return { hosts, options, error: `不支持的 ssh 选项 -${ch}` };
      }
      i++;
      continue;
    }
    add(sshDestinationHost(a));
    break;
  }
  return { hosts, options, error: null };
}

/** Strictly parse curl targets (scheme-less URLs included) → [hosts, error]. */
export function curlDestinations(args: string[]): [string[], string | null] {
  const hosts: string[] = [];
  const addTarget = (raw: string): void => {
    const s = raw.trim().replaceAll("{secret}", "X").replaceAll("{username}", "X");
    if (!s) return;
    if (/[{}*]/.test(s)) throw new Error(`curl URL 不支持通配符：${JSON.stringify(raw)}`);
    let target: string;
    if (s.includes("://")) {
      const scheme = s.slice(0, s.indexOf("://")).toLowerCase();
      if (scheme !== "http" && scheme !== "https") throw new Error(`curl 只允许 http/https 目标：${JSON.stringify(raw)}`);
      target = s;
    } else {
      if (s.includes("[") && !s.startsWith("[")) throw new Error(`无法识别 curl 目标：${JSON.stringify(raw)}`);
      target = "http://" + s;
    }
    let url: URL;
    try {
      url = new URL(target);
    } catch {
      throw new Error(`无法识别 curl 目标：${JSON.stringify(raw)}`);
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new Error(`curl 只允许 http/https 目标：${JSON.stringify(raw)}`);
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
        } else throw new Error("--url 缺少值");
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

export function normHost(h: string | null | undefined): string {
  let s = String(h ?? "").trim().toLowerCase();
  if (!s) return "";
  if (s.startsWith("[")) return s.includes("]") ? s.slice(1, s.indexOf("]")) : s.slice(1);
  if ((s.match(/:/g) || []).length === 1) s = s.split(":", 1)[0];
  return s;
}

export function urlHost(url: string): string | null {
  try {
    const u = new URL(String(url ?? "").trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return normHost(u.hostname) || null;
  } catch {
    return null;
  }
}

function cleanDbHost(value: string): string {
  let s = String(value ?? "").trim();
  if (s.toLowerCase().startsWith("tcp:")) s = s.slice(4);
  s = s.split(",", 1)[0];
  if (s.includes("@")) s = s.slice(s.lastIndexOf("@") + 1);
  return normHost(s);
}

function dsnHosts(value: string): string[] {
  const out: string[] = [];
  const text = String(value ?? "").trim();
  if (!text) return out;
  if (text.includes("://")) {
    try {
      const host = safeHostname(new URL(text).hostname);
      if (host) out.push(host);
    } catch {
      /* ignore malformed DSN fragment */
    }
  }
  const re = /(?:^|\s)host\s*=\s*('(?:[^']|'')*'|"[^"]*"|\S+)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    const raw = m[1].replace(/^['"]|['"]$/g, "");
    for (const part of raw.split(",")) {
      try {
        const host = safeHostname(part.trim());
        if (host) out.push(host);
      } catch {
        /* skip invalid fragment */
      }
    }
  }
  return out;
}

/** Extract target hosts from curl / ssh / mysql / psql / sqlcmd argv. */
export function extractDestinationsStrict(argv: string[]): [string[], string | null] {
  if (!argv || argv.length === 0) return [[], null];
  const prog = progKey(argv[0]);
  const args = argv.slice(1);
  const hosts: string[] = [];
  const add = (h: string) => {
    const n = normHost(h.split("@").pop() ?? "");
    if (n && !hosts.includes(n)) hosts.push(n);
  };
  if (prog === "curl") {
    try {
      return curlDestinations(args);
    } catch (e: any) {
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

export function validateArgv(cfg: any, argv: string[]): string | null {
  const ex = cfg?.exec || {};
  const allowed = new Set<string>();
  for (const c of ex.allowed_commands || []) if (typeof c === "string" && c.trim()) allowed.add(progKey(c));
  if (!Array.isArray(argv) || argv.length === 0) return "argv 不能为空";
  const rawName = String(argv[0]).trim();
  if (!rawName || rawName.startsWith("-")) return "argv[0] 必须是命令名";
  if (/[/\\:\x00]/.test(rawName)) return "argv[0] 只能是命令名（如 curl），不允许带路径/盘符";
  const prog = progKey(rawName);
  if (!allowed.has(prog)) return `命令 ${JSON.stringify(prog)} 不在白名单 ${JSON.stringify([...allowed].sort())} 内（解释器一律禁止）`;
  const deniedFlags = new Set<string>((Array.isArray(ex.denied_flags) ? ex.denied_flags : []).map(String));
  const deniedSubs = (Array.isArray(ex.denied_substrings) ? ex.denied_substrings : []).map((s: unknown) => String(s).toLowerCase());
  const deniedShort = new Set<string>();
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
          if (!keyword) return "ssh -o 缺少配置项名称";
          if (!SSH_SAFE_OPTION_KEYWORDS.has(keyword)) {
            return `ssh 配置项 ${JSON.stringify(keyword)} 不在允许列表内（可能改变目标主机或执行本地命令）`;
          }
        }
      }
    }
    for (const s of SSH_HARD_DENIED_SUBSTRINGS) if (!deniedSubs.includes(s)) deniedSubs.push(s);
  }
  for (const a of argv.slice(1)) {
    if (a.includes("\x00")) return "参数含 NUL";
    if (prog === "curl" && a.startsWith("--")) {
      const head = a.split("=", 1)[0].toLowerCase();
      if (CURL_HARD_DENIED_LONG.has(head) || head.startsWith("--proxy")) {
        return `curl 选项 ${JSON.stringify(head)} 被禁止（会改变目标主机或跟随重定向）`;
      }
    }
    if (prog === "curl" && a.startsWith("-") && !a.startsWith("--") && a.length > 1) {
      const hardShorts = new Set([...CURL_HARD_DENIED_SHORT, ...deniedShort]);
      const hit = [...new Set(curlShortOptionChars(a.slice(1)).filter((ch) => hardShorts.has(ch)))].sort();
      if (hit.length) return `curl 参数 ${JSON.stringify(a)} 含被禁止的短选项 ${JSON.stringify(hit)}（代理/跟随重定向）`;
    }
    if (prog === "mysql" || prog === "psql") {
      if (a.startsWith("--")) {
        const head = a.split("=", 1)[0].toLowerCase();
        if (prog === "mysql" && (head.startsWith("--defaults-") || head === "--login-path" || head === "--protocol")) {
          return `mysql 选项 ${JSON.stringify(head)} 被禁止（可能从配置文件/登录路径改目标）`;
        }
        if (prog === "psql" && head === "--service") return "psql 的 --service 选项被禁止（可能从服务文件改目标）";
      }
    }
    if (deniedFlags.has(a)) return `参数 ${JSON.stringify(a)} 被禁止（会回显凭据）`;
    if (a.startsWith("-") && a.includes("=")) {
      const head = a.split("=", 1)[0];
      if (deniedFlags.has(head)) return `参数 ${JSON.stringify(head)} 被禁止（会回显凭据）`;
    }
    if (a.startsWith("-") && !a.startsWith("--") && a.length > 2) {
      const chars = prog === "curl" ? curlShortOptionChars(a.slice(1)) : a.slice(1).split("");
      const hit = [...new Set(chars.filter((ch) => deniedShort.has(ch)))].sort();
      if (hit.length) return `参数 ${JSON.stringify(a)} 含被禁止的短选项 ${JSON.stringify(hit)}（会回显凭据）`;
    }
    const low = a.toLowerCase();
    for (const s of deniedSubs) if (low.includes(s)) return `参数含被禁止的片段 ${JSON.stringify(s)}`;
  }
  return null;
}
