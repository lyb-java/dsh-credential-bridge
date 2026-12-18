#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kp-broker —— 凭证 broker：账号可读，密码只能"用"不能"看"

核心机制
--------
1. 主密码只在启动时由人手工输入一次，仅存在于本进程内存，**绝不落盘**。
2. AI 拿不到解锁材料 → 物理上无法自行解密 kdbx → "只能用不能看"是强制的，不是约定。
3. 对外只暴露 5 个接口：
     GET  /health   存活探活（条目数、库路径、启动时长，无凭据）
     GET  /list     条目名 / 用户名 / URL（不含密码，默认不含备注）
     GET  /search   同上，按关键词过滤
     POST /exec     {entry, argv[]} → 解密并把密码注入子进程，只回 stdout/stderr
     POST /index    重新生成索引 Markdown（默认 index_file，给 AI 当"账号目录"）
4. 执行白名单 + 危险参数黑名单 + 输出脱敏 + 审计日志（不记密码）。

用法
----
    python kp-broker.py                      # 交互输入主密码（推荐）
    python kp-broker.py --port 18765
    python kp-broker.py --key-file X --no-password   # 仅供自测：密钥文件库
    python kp-broker.py --password-stdin     # 从 stdin 读主密码（脚本用，注意上游别留痕）

自测（不碰真实库）
------------------
    python kp-broker.py --database /tmp/kptest/db1.kdbx --key-file /tmp/kptest/kf.key --no-password --port 18799
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
if os.environ.get("KP_STATE_DIR"):
    STATE_DIR = Path(os.environ["KP_STATE_DIR"])
else:
    STATE_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "kp-broker"
AUDIT_FILE = STATE_DIR / "audit.log"
TOKEN_FILE = STATE_DIR / "token"
MASTER_FILE = STATE_DIR / "master.dpapi"     # DPAPI 保护的主密码（可选，用户显式开启）
VERSION = "2.0"
REDACTED = "«REDACTED»"

# broker 跑在 pythonw（无控制台）时，每个 console 子进程都会弹一个新黑窗
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


# ---------------------------------------------------------------- 基础工具

def dec(b: bytes) -> str:
    """keepassxc-cli 在 Windows 上输出 UTF-8；兜底 gbk。"""
    for enc in ("utf-8", "gbk"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", "replace")


def has_real_console() -> bool:
    """True only when stdin is an interactive Windows console.

    `sys.stdin.isatty()` is unreliable on Windows: a NUL device (which is what
    Node's stdio:'ignore' / subprocess.DEVNULL hands a child) reports as a tty,
    which would block startup in getpass() forever. Ask the console API instead.
    """
    if os.name != "nt":
        try:
            return bool(sys.stdin and sys.stdin.isatty())
        except Exception:
            return False
    try:
        import ctypes
        h = ctypes.windll.kernel32.GetStdHandle(-10)   # STD_INPUT_HANDLE
        mode = ctypes.c_uint32()
        return bool(ctypes.windll.kernel32.GetConsoleMode(h, ctypes.byref(mode)))
    except Exception:
        return False


_AUDIT_LOCK = threading.Lock()
_AUDIT = {"ready": False, "seq": 0, "hash": "0" * 64}


def _audit_hash(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    raw = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _audit_init() -> None:
    """接上已有的哈希链；旧版无链日志改名归档（不删）。"""
    _AUDIT.update(ready=True, seq=0, hash="0" * 64)
    if not AUDIT_FILE.exists():
        return
    try:
        lines = [ln for ln in AUDIT_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except OSError:
        lines = []
    if not lines:
        return
    try:
        first = json.loads(lines[0])
        last = json.loads(lines[-1])
        if "hash" not in first or "hash" not in last:
            raise ValueError("legacy audit log")
        _AUDIT["seq"] = int(last.get("seq", len(lines)))
        _AUDIT["hash"] = str(last["hash"])
    except (ValueError, KeyError, json.JSONDecodeError):
        legacy = AUDIT_FILE.with_name(f"audit.log.legacy-{time.strftime('%Y%m%d-%H%M%S')}")
        try:
            AUDIT_FILE.replace(legacy)
        except OSError:
            pass
        _AUDIT.update(seq=0, hash="0" * 64)


def audit(rec: dict) -> None:
    """追加一条哈希链审计：每行带 seq / prev / hash，改一行后面全对不上。"""
    rec = dict(rec)
    rec.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    with _AUDIT_LOCK:
        if not _AUDIT["ready"]:
            _audit_init()
        rec["seq"] = _AUDIT["seq"] + 1
        rec["prev"] = _AUDIT["hash"]
        rec["hash"] = _audit_hash(rec)
        try:
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            with AUDIT_FILE.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            _AUDIT["seq"] = rec["seq"]
            _AUDIT["hash"] = rec["hash"]
        except OSError as e:
            # 审计写不进去必须显式喊出来，不能静默丢
            print(f"[kp-broker] 审计日志写入失败: {e}", file=sys.stderr)


def verify_audit(path: Path | None = None) -> dict:
    """重算哈希链。返回 {ok, lines, first_bad, error}。"""
    p = Path(path) if path is not None else AUDIT_FILE
    prev = "0" * 64
    n = 0
    try:
        with p.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                n += 1
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    return {"ok": False, "lines": n - 1, "first_bad": n, "error": "不是合法 JSON"}
                if rec.get("seq") != n or rec.get("prev") != prev or rec.get("hash") != _audit_hash(rec):
                    return {"ok": False, "lines": n - 1, "first_bad": n, "error": "哈希链断裂或整行被改"}
                prev = rec["hash"]
    except OSError as e:
        return {"ok": False, "lines": 0, "first_bad": None, "error": str(e)}
    if n == 0:
        return {"ok": False, "lines": 0, "first_bad": None, "error": "审计日志不存在或为空"}
    return {"ok": True, "lines": n, "first_bad": None, "error": None}


def _secret_variants(secret: str) -> set[str]:
    if not secret:
        return set()
    out = {secret}
    try:
        out.add(base64.b64encode(secret.encode("utf-8")).decode("ascii"))
        out.add(base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii"))
    except Exception:
        pass
    out.add(urllib.parse.quote(secret, safe=""))
    out.add(urllib.parse.quote_plus(secret))
    out.add(json.dumps(secret, ensure_ascii=False)[1:-1])   # JSON 转义形态
    try:
        out.add(secret.encode("utf-8").hex())
    except Exception:
        pass
    return {v for v in out if v}


def redact(text: str, secret: str) -> str:
    """把密码本体及其常见编码形态替换掉。"""
    if not text or not secret:
        return text
    return redact_all(text, [secret])


def redact_all(text: str, secrets: list[str]) -> str:
    """一次替换多个敏感值（密码、完整认证头、含密码的整段 argv 的 base64 等）。"""
    if not text:
        return text
    variants: set[str] = set()
    for s in secrets or []:
        vs = _secret_variants(s)
        variants |= vs
        variants |= {v.rstrip("=") for v in vs if v.rstrip("=")}
    for v in sorted((v for v in variants if v), key=len, reverse=True):
        text = text.replace(v, REDACTED)
    return text


_ATTACH_RE = re.compile(r"^\s+(.+?)\s+\((\d+)\s*B\)\s*$")
_ATTACH_HEAD = re.compile(r"^\s*(附件|Attachments?)\s*[:：]\s*$", re.IGNORECASE)


def parse_attachments(text: str) -> list[dict]:
    """解析 `show --show-attachments` 末尾的附件清单（中英文都认）。"""
    out: list[dict] = []
    started = False
    for line in text.replace("\r\n", "\n").split("\n"):
        if _ATTACH_HEAD.match(line):
            started = True
            continue
        if not started:
            continue
        m = _ATTACH_RE.match(line)
        if m:
            out.append({"name": m.group(1).strip(), "bytes": int(m.group(2))})
    return out


def secure_unlink(p: Path) -> None:
    """先覆写再删（Windows 上删除不是擦除，这是尽力而为）。"""
    try:
        n = p.stat().st_size
        with open(p, "r+b") as f:
            f.write(os.urandom(n))
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    for _ in range(3):
        try:
            p.unlink()
            return
        except FileNotFoundError:
            return
        except OSError:
            time.sleep(0.05)


def parse_export_xml(text: str) -> list[dict]:
    """
    解析 `keepassxc-cli export -f xml` 的输出。

    为什么用它：逐条 `show` 是 N 次解密（本机 98 条要 2 分钟以上），
    `export` 只要 1 次解密。密码字段**从不读取**（Key=="Password" 直接跳过），
    XML 只在内存里过一遍就丢弃。
    """
    import xml.etree.ElementTree as ET

    root = ET.fromstring(text)
    items: list[dict] = []

    def walk(group, prefix: str, is_root: bool = False) -> None:
        name = (group.findtext("Name") or "").strip()
        # 顶层 Group 是库的根容器，`ls -R` 也不显示它 → 路径里跳过这一层
        path = prefix if is_root else (f"{prefix}/{name}" if prefix else name)
        # 只取 Group 的直接子 Entry；History 里的 Entry 是嵌套的，不会进来
        for e in group.findall("Entry"):
            kv: dict[str, str] = {}
            for s in e.findall("String"):
                k = (s.findtext("Key") or "").strip()
                if not k or k == "Password":
                    continue
                kv[k] = s.findtext("Value") or ""
            title = kv.get("Title", "")
            # Only record that a TOTP is configured; never expose the seed/value.
            has_totp = bool((kv.get("otp") or kv.get("TOTP Seed") or "").strip())
            items.append({
                "path": f"{path}/{title}" if path else title,
                "title": title,
                "username": kv.get("UserName", ""),
                "url": kv.get("URL", ""),
                "has_totp": has_totp,
                "notes": kv.get("Notes", ""),
            })
        for g in group.findall("Group"):
            walk(g, path)

    for g in root.findall("./Root/Group"):
        walk(g, "", is_root=True)
    return items


def parse_ls(text: str) -> list[str]:
    """
    解析 `keepassxc-cli ls -R` 的输出：
        demo
        我的 组/
          带 空格 条目
    组行以 / 结尾，缩进表示层级；条目行带缩进 → 拼成 组/条目。
    """
    out: list[str] = []
    stack: list[tuple[int, str]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        name = line.strip()
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if name.endswith("/"):
            stack.append((indent, name[:-1]))
        else:
            out.append("/".join([s[1] for s in stack] + [name]))
    return out


# ---------------------------------------------------------------- 保险箱访问

class VaultLocked(RuntimeError):
    """凭证库处于锁定状态（内存里没有主密码）。"""


_URL_RE = re.compile(r"^https?://", re.IGNORECASE)


def prog_key(value: str) -> str:
    """Normalize a command name to a bare lowercase key (no .exe)."""
    base = os.path.basename(str(value or "").strip()).lower()
    return base[:-4] if base.endswith(".exe") else base


def _safe_hostname(raw: str) -> str:
    """Validate a hostname/IP extracted from a URL; raise ValueError if unsure."""
    host = (raw or "").strip().lower().strip("[]")
    if not host or len(host) > 253:
        raise ValueError(f"无法识别 URL 主机：{raw!r}")
    if ":" in host:
        # IPv6 literal (urllib already validated its brackets); only hex/colon/dot.
        if not re.fullmatch(r"[0-9a-f:.]+", host):
            raise ValueError(f"无法识别 IPv6 主机：{raw!r}")
        return host
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise ValueError(f"无法识别 URL 主机：{raw!r}") from e
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*", ascii_host):
        raise ValueError(f"无法识别 URL 主机：{raw!r}")
    return ascii_host


# curl options that change the actual network destination or follow redirects.
# They are denied for `cred_exec` regardless of the user's denied_flags list.
CURL_DENIED_LONG = {
    "--location", "--location-trusted", "--follow",
    "--connect-to", "--resolve", "--unix-socket", "--abstract-unix-socket",
    "--preproxy", "--socks4", "--socks4a", "--socks5", "--socks5-hostname",
    "--proxy1.0", "--haproxy-protocol", "--proxy-http2",
}
CURL_DENIED_SHORT = {"x", "L"}

# curl options that consume the next argv token as their value. This list is
# used only to decide which tokens are option values, never to allow an option.
CURL_VALUE_OPTIONS_LONG = {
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
}
CURL_VALUE_OPTIONS_SHORT = set("AbcCdDeEFHKmoPQRtTuUwxXyYz")


def _curl_destinations(args: list[str]) -> tuple[list[str], str | None]:
    """Strictly parse curl targets (scheme-less URLs included) and return (hosts, error)."""
    hosts: list[str] = []
    urls: list[str] = []

    def add_target(raw: str) -> None:
        # The broker's {secret}/{username} placeholders are substituted after
        # policy checks; treat them as inert text for URL parsing so a normal
        # query like ?token={secret} is not mistaken for curl URL globbing.
        s = raw.strip().replace("{secret}", "X").replace("{username}", "X")
        if not s:
            return
        if any(c in s for c in "{}*"):
            raise ValueError(f"curl URL 不支持通配符：{raw!r}")
        if "://" in s:
            scheme = urllib.parse.urlsplit(s).scheme.lower()
            if scheme not in ("http", "https"):
                raise ValueError(f"curl 只允许 http/https 目标：{raw!r}")
            target = s
        else:
            if "[" in s and not s.startswith("["):
                raise ValueError(f"无法识别 curl 目标：{raw!r}")
            target = "http://" + s
        try:
            u = urllib.parse.urlsplit(target)
            host = _safe_hostname(u.hostname or "")
        except ValueError:
            raise
        except Exception as e:
            raise ValueError(f"无法识别 curl 目标：{raw!r}") from e
        urls.append(target)
        if host not in hosts:
            hosts.append(host)

    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            while i < len(args):
                add_target(args[i])
                i += 1
            break
        if a.startswith("--"):
            name, has_eq, value = a.partition("=")
            name = name.lower()
            if name == "--url":
                if has_eq:
                    add_target(value)
                elif i + 1 < len(args):
                    i += 1
                    add_target(args[i])
                else:
                    raise ValueError("--url 缺少值")
                i += 1
                continue
            if name in CURL_VALUE_OPTIONS_LONG and not has_eq:
                i += 2
                continue
            i += 1
            continue
        if a.startswith("-") and len(a) > 1:
            cluster = a[1:]
            i += 1
            for j, ch in enumerate(cluster):
                if ch in CURL_VALUE_OPTIONS_SHORT:
                    if j == len(cluster) - 1:
                        i += 1  # value is the next token
                    break
            continue
        add_target(a)
        i += 1
    return hosts, None


def _dpapi_entropy(db_path: str) -> bytes:
    """DPAPI 的附加熵：把密文绑定到这个具体 kdbx 路径上。"""
    return ("kp-broker:" + os.path.normcase(os.path.abspath(str(db_path)))).encode("utf-8")


def norm_host(h: str | None) -> str:
    """主机归一化：小写、去括号、去端口。"""
    s = (h or "").strip().lower()
    if not s:
        return ""
    if s.startswith("["):
        return s[1:s.find("]")] if "]" in s else s[1:]
    if s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s


def url_host(url: str) -> str | None:
    try:
        u = urllib.parse.urlsplit((url or "").strip())
        if u.scheme.lower() not in ("http", "https"):
            return None
        return norm_host(u.hostname) or None
    except ValueError:
        return None


def _clean_db_host(value: str) -> str:
    s = (value or "").strip()
    if s.lower().startswith("tcp:"):
        s = s[4:]
    s = s.split(",")[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    return norm_host(s)


def _dsn_hosts(value: str) -> list[str]:
    """Extract hosts from a URI DSN or key=value conninfo string."""
    out: list[str] = []
    text = (value or "").strip()
    if not text:
        return out
    if "://" in text:
        try:
            u = urllib.parse.urlsplit(text)
            host = _safe_hostname(u.hostname or "")
            if host:
                out.append(host)
        except (ValueError, Exception):             # noqa: BLE001
            pass
    for m in re.finditer(r"(?:^|\s)host\s*=\s*('(?:[^']|'')*'|\"[^\"]*\"|\S+)", text, re.I):
        raw = m.group(1).strip("'\"")
        for part in raw.split(","):
            try:
                host = _safe_hostname(part.strip())
            except ValueError:
                continue
            if host:
                out.append(host)
    return out


def extract_destinations_strict(argv: list[str]) -> tuple[list[str], str | None]:
    """从 curl / ssh / mysql / psql / sqlcmd 的参数里提取目标主机（用于 host 策略）。

    curl 交给严格解析器（含无协议 URL、--url、多 URL）；其他命令返回尽力解析的
    主机列表。调用方在启用主机策略时对空列表必须 fail-closed（见 /exec）。
    """
    if not argv:
        return [], None
    prog = prog_key(argv[0])
    args = argv[1:]
    hosts: list[str] = []

    def add(h: str) -> None:
        h = norm_host(h.split("@")[-1])
        if h and h not in hosts:
            hosts.append(h)

    if prog == "curl":
        try:
            hosts, _ = _curl_destinations(args)
        except ValueError as e:
            return [], str(e)
        return hosts, None
    elif prog == "ssh":
        takes_arg = {"-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l",
                     "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-s", "-W", "-w"}
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                i += 1
                continue
            if a.startswith("-"):
                i += 2 if a in takes_arg else 1
                continue
            if "@" in a:
                a = a.rsplit("@", 1)[1]
            add(a)
            break
    elif prog in ("mysql", "psql"):
        for i, a in enumerate(args):
            if a in ("-h", "--host") and i + 1 < len(args):
                add(_clean_db_host(args[i + 1]))
            elif a.startswith("--host="):
                add(_clean_db_host(a.split("=", 1)[1]))
            elif a.startswith("-h") and len(a) > 2:
                add(_clean_db_host(a[2:]))
        for a in args:
            for host in _dsn_hosts(a):
                add(host)
        if not hosts:
            add("localhost")
    elif prog == "sqlcmd":
        for i, a in enumerate(args):
            if a == "-S" and i + 1 < len(args):
                add(_clean_db_host(args[i + 1]))
            elif a.startswith("-S") and len(a) > 2:
                add(_clean_db_host(a[2:]))
        if not hosts:
            add("localhost")
    return hosts, None


def extract_destinations(argv: list[str]) -> list[str]:
    """Backward-compatible list wrapper (not used by the HTTP /exec handler)."""
    hosts, _ = extract_destinations_strict(argv)
    return hosts


def default_approver(entry: str, action: str, host: str, detail: str, timeout: int) -> str:
    """弹 kp-approve.py 审批卡；失败/超时一律 deny。"""
    exe = sys.executable
    if exe.lower().endswith("python.exe") and os.name == "nt":
        cand = exe[:-len("python.exe")] + "pythonw.exe"
        if os.path.isfile(cand):
            exe = cand
    args = [exe, str(HERE / "kp-approve.py"), "--entry", entry, "--action", action,
            "--host", host or "", "--detail", (detail or "")[:400], "--timeout", str(int(timeout))]
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout + 15,
                           creationflags=CREATE_NO_WINDOW)
        choice = dec(p.stdout).strip().lower()
        return choice if choice in ("once", "until_lock", "deny") else "deny"
    except Exception:
        return "deny"


def windows_desktop_locked() -> bool | None:
    """Best-effort Windows lock-screen probe.

    Returns True when the input desktop is unavailable or is not the normal
    "Default" desktop (for example "Winlogon"). Returns None when the probe is
    unsupported or fails for an unexpected reason.
    """
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        user32.OpenInputDesktop.restype = wintypes.HANDLE
        user32.CloseDesktop.argtypes = [wintypes.HANDLE]
        user32.CloseDesktop.restype = wintypes.BOOL
        user32.GetUserObjectInformationW.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ]
        user32.GetUserObjectInformationW.restype = wintypes.BOOL

        hdesk = user32.OpenInputDesktop(0, False, 0x0001)  # DESKTOP_READOBJECTS
        if not hdesk:
            return True
        try:
            buf = ctypes.create_unicode_buffer(256)
            needed = wintypes.DWORD()
            # UOI_NAME = 2
            if not user32.GetUserObjectInformationW(hdesk, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
                return None
            return buf.value.strip().lower() != "default"
        finally:
            user32.CloseDesktop(hdesk)
    except Exception:
        return None


class Vault:
    def __init__(self, cfg: dict, unlock_args: list[str], master_pw: str | None):
        self.cli = cfg["keepassxc_cli"]
        self.db = cfg["database"]
        self.unlock = list(unlock_args)   # 例如 ["--no-password", "-k", "kf.key"]
        self.pw = master_pw               # 主密码，仅内存
        self.ssh_cfg = cfg.get("ssh", {}) or {}
        self.overrides = cfg.get("command_overrides", {}) or {}
        self._allowed_commands = list((cfg.get("exec") or {}).get("allowed_commands") or [])
        self._lock = threading.RLock()
        self._cache: list[dict] | None = None
        self._cache_ts = 0.0
        # 密钥文件库（--no-password）没有内存里的主密码，锁不了；主密码库初始为锁定
        self._locked = master_pw is None and "--no-password" not in self.unlock
        self._unlocked_at = 0.0 if self._locked else time.time()

    # -- 锁定 / 解锁 -----------------------------------------------
    def is_locked(self) -> bool:
        return self._locked

    @property
    def unlocked_at(self) -> float:
        return self._unlocked_at

    def lock(self) -> bool:
        """清掉内存里的主密码并丢弃缓存；密钥文件库锁不了，返回 False。"""
        with self._lock:
            if "--no-password" in self.unlock:
                return False
            self.pw = None
            self._locked = True
            self._unlocked_at = 0.0
            self._cache = None
            self._cache_ts = 0.0
            return True

    def do_unlock(self, master: str, force_verify: bool = False) -> None:
        """用主密码解锁并验证；失败时恢复原状态。已解锁且不要求复核时直接返回。"""
        with self._lock:
            if not master:
                raise ValueError("主密码为空")
            if not self._locked and not force_verify:
                if not self._unlocked_at:
                    self._unlocked_at = time.time()
                return
            old_pw, old_locked, old_unlocked_at = self.pw, self._locked, self._unlocked_at
            self.pw, self._locked, self._cache = master, False, None
            self._cache_ts = 0.0
            try:
                self.listing(ttl=0)
            except Exception:
                self.pw, self._locked, self._cache = old_pw, old_locked, None
                self._cache_ts = 0.0
                self._unlocked_at = old_unlocked_at
                raise
            self._unlocked_at = time.time()

    # -- 底层调用 --------------------------------------------------
    def _stdin(self, extra: list[str] | None = None) -> bytes | None:
        """主密码 + 额外输入行（例如条目的新密码 + 确认）。"""
        parts = ([self.pw] if self.pw else []) + list(extra or [])
        if not parts:
            return None
        return ("\n".join(parts) + "\n").encode("utf-8")

    def _run(self, args: list[str], timeout: int = 60,
             extra_stdin: list[str] | None = None):
        if self._locked:
            raise VaultLocked("凭证库已锁定")
        p = subprocess.run(
            [self.cli, *args],
            input=self._stdin(extra_stdin),
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        return p.returncode, dec(p.stdout), dec(p.stderr)

    # -- 读接口 ----------------------------------------------------
    def paths(self) -> list[str]:
        rc, out, err = self._run(["ls", "-R", *self.unlock, self.db])
        if rc != 0:
            raise RuntimeError(err.strip() or f"ls 失败 rc={rc}")
        return parse_ls(out)

    def fields(self, path: str, want_notes: bool = False) -> dict | None:
        attrs = ["-a", "Title", "-a", "UserName", "-a", "URL"]
        if want_notes:
            attrs += ["-a", "Notes"]
        rc, out, err = self._run(
            ["show", "-q", *attrs, *self.unlock, self.db, path]
        )
        if rc != 0:
            return None
        lines = out.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        rec = {
            "path": path,
            "title": lines[0] if len(lines) > 0 else "",
            "username": lines[1] if len(lines) > 1 else "",
            "url": lines[2] if len(lines) > 2 else "",
        }
        if want_notes:
            rec["notes"] = "\n".join(lines[3:]).rstrip("\n")
        return rec

    def listing(self, want_notes: bool = False, ttl: int = 300) -> list[dict]:
        """
        整库条目（不含密码）。带缓存。

        实现要点：用 `export -f xml` 一次解密拿全库，而不是逐条 `show`
        （逐条是 N 次 Argon2，98 条要 2 分钟以上；export 只要 1 次）。
        密码字段在解析时就被跳过，不会进入 items。
        """
        with self._lock:
            now = time.time()
            if self._cache is not None and now - self._cache_ts < ttl:
                cached_has_notes = any("notes" in r for r in self._cache)
                # 缓存里没有备注而这次要备注 → 必须重建
                if cached_has_notes or not want_notes:
                    return self._cache
            rc, out, err = self._run(["export", "-q", "-f", "xml",
                                      *self.unlock, self.db])
            if rc != 0:
                raise RuntimeError(err.strip() or f"export 失败 rc={rc}")
            items = parse_export_xml(out)
            if not want_notes:
                for r in items:
                    r.pop("notes", None)
            self._cache = items
            self._cache_ts = now
            return items

    # -- 密码（唯一出口是 exec）------------------------------------
    def secret(self, path: str) -> str:
        rc, out, err = self._run(
            ["show", "-q", "-s", "-a", "Password", *self.unlock, self.db, path]
        )
        if rc != 0:
            raise KeyError(err.strip() or f"取值失败 rc={rc}")
        return out.rstrip("\r\n")

    def resolve_executable(self, raw_name: str) -> str:
        """Resolve an allowlisted command key to a trusted executable path.

        The model's argv[0] is only a KEY. Trusted inputs decide the path:
        config command_overrides (for an allowlisted command name), an absolute
        path explicitly listed in exec.allowed_commands, or PATH lookup.
        """
        prog = prog_key(raw_name)
        override = self.overrides.get(prog)
        if isinstance(override, str) and override.strip():
            return override.strip()
        for item in self._allowed_commands:
            if isinstance(item, str) and any(sep in item for sep in ("/", "\\")):
                if prog_key(item) == prog:
                    return item
        import shutil
        found = shutil.which(prog)
        if not found and os.name == "nt":
            found = shutil.which(prog + ".exe")
        return found or prog

    def find_item(self, entry: str, ttl: int = 300) -> dict | None:
        """从（已缓存的）条目列表里找一条：先按完整路径，再按标题。"""
        items = self.listing(ttl=ttl)
        for r in items:
            if r.get("path") == entry:
                return r
        for r in items:
            if r.get("title") == entry:
                return r
        return None

    def totp(self, entry: str) -> dict:
        """让 keepassxc-cli 用条目里的 TOTP 设置算当前码；只回验证码，不回种子。"""
        if not entry or entry.startswith("-"):
            raise ValueError("entry 非法")
        rc, out, err = self._run(["show", "-q", "-t", *self.unlock, self.db, entry])
        if rc != 0:
            raise KeyError(err.strip() or f"读取 TOTP 失败 rc={rc}")
        code = ""
        for line in out.replace("\r", "\n").split("\n"):
            s = line.strip()
            if s.isdigit() and 6 <= len(s) <= 8:
                code = s
                break
        if not code:
            raise RuntimeError("无法解析该条目的 TOTP（KeePassXC 没有返回数字验证码）")
        period = 30
        remaining = period - int(time.time()) % period
        return {"code": code, "period": period, "remaining": remaining}

    def run_with_secret(self, entry: str, argv: list[str],
                        use_stdin: bool = False, timeout: int = 60):
        """解密 → 注入 → 执行。返回 (rc, stdout, stderr, sensitive_values)。
        sensitive_values 除了密码本体，还有「含密码的完整参数」的 base64
        （例如 curl -u user:pass 的 Basic 头），供输出脱敏一并替换。"""
        secret = self.secret(entry)
        exe = self.resolve_executable(argv[0])
        real_argv = [exe] + [a.replace("{secret}", secret) for a in argv[1:]]
        sensitive = [secret]
        for a in real_argv:
            if a != secret and secret in a:
                try:
                    sensitive.append(base64.b64encode(a.encode("utf-8")).decode("ascii"))
                except Exception:
                    pass
        stdin_data = (secret + "\n").encode("utf-8") if use_stdin else None
        try:
            p = subprocess.run(
                real_argv,
                input=stdin_data,
                capture_output=True,
                timeout=timeout, creationflags=CREATE_NO_WINDOW)
            return p.returncode, dec(p.stdout), dec(p.stderr), sensitive
        except FileNotFoundError:
            return 127, "", f"命令不存在: {argv[0]}", sensitive
        except subprocess.TimeoutExpired:
            return 124, "", f"执行超时（{timeout}s）", sensitive
        except OSError as e:
            return 126, "", f"无法执行: {e}", sensitive

    def entry_count(self) -> int | None:
        """缓存里已知的条目数；没建过缓存就返回 None（不做解密）。"""
        return len(self._cache) if self._cache is not None else None

    def _invalidate(self) -> None:
        """任何写操作后必须让列表缓存失效，否则 /list 会返回旧快照。"""
        with self._lock:
            self._cache = None
            self._cache_ts = 0.0

    # -- 写入（主密码不出内存；每次写都进审计日志）------------------
    def mkdir(self, group: str) -> dict:
        group = (group or "").strip().strip("/")
        if not group:
            raise ValueError("group 不能为空")
        rc, out, err = self._run(["mkdir", "-q", *self.unlock, self.db, group])
        low = err.lower()
        # 中文提示是「群组 X 已经存在！」，别只匹配「已存在」
        exists = ("存在" in err) or ("already exists" in low)
        if rc != 0 and not exists:
            raise RuntimeError(err.strip() or f"mkdir 失败 rc={rc}")
        self._invalidate()
        return {"group": group, "created": rc == 0, "already_existed": exists}

    def add_entry(self, group: str = "", title: str = "", username: str = "",
                  password: str | None = None, url: str = "",
                  notes: str = "") -> dict:
        title = (title or "").strip()
        if not title:
            raise ValueError("title 不能为空")
        path = f"{group.strip('/')}/{title}" if group.strip("/") else title
        if path.startswith("-"):
            raise ValueError("path 非法")
        args = ["add", "-q"]
        if password is not None:
            args.append("-p")
        if username:
            args += ["-u", username]
        if url:
            args += ["--url", url]
        if notes:
            args += ["--notes", notes]
        args += [*self.unlock, self.db, path]
        extra = [password, password] if password is not None else None
        rc, out, err = self._run(args, extra_stdin=extra)
        if rc != 0:
            raise RuntimeError(err.strip() or f"add 失败 rc={rc}")
        self._invalidate()
        return {"path": path}

    def edit_entry(self, entry: str, title: str | None = None,
                   username: str | None = None, password: str | None = None,
                   url: str | None = None, notes: str | None = None) -> dict:
        if not entry or entry.startswith("-"):
            raise ValueError("entry 非法")
        args = ["edit", "-q"]
        if title is not None:
            args += ["--title", title]
        if username is not None:
            args += ["-u", username]
        if url is not None:
            args += ["--url", url]
        if notes is not None:
            args += ["--notes", notes]
        if password is not None:
            args.append("-p")
        args += [*self.unlock, self.db, entry]
        extra = [password, password] if password is not None else None
        rc, out, err = self._run(args, extra_stdin=extra)
        if rc != 0:
            raise RuntimeError(err.strip() or f"edit 失败 rc={rc}")
        self._invalidate()
        return {"entry": entry, "title": title}

    def attach(self, entry: str, path: str, name: str | None = None) -> dict:
        if not entry or entry.startswith("-"):
            raise ValueError("entry 非法")
        src = Path(path)
        if not src.is_file():
            raise FileNotFoundError(f"文件不存在: {path}")
        att = (name or src.name).strip()
        rc, out, err = self._run(
            ["attachment-import", "-q", "-f", *self.unlock, self.db, entry, att, str(src)]
        )
        if rc != 0:
            raise RuntimeError(err.strip() or f"导入附件失败 rc={rc}")
        self._invalidate()
        return {"entry": entry, "attachment": att, "bytes": src.stat().st_size}

    # -- SSH 密钥：只能用、不能看 ----------------------------------
    def attachments(self, entry: str) -> list[dict]:
        rc, out, err = self._run(
            ["show", "-q", "--show-attachments", *self.unlock, self.db, entry]
        )
        if rc != 0:
            raise KeyError(err.strip() or f"读取条目失败 rc={rc}")
        return parse_attachments(out)

    def ssh_add_exe(self) -> str:
        return self.ssh_cfg.get("ssh_add") or "ssh-add"

    def ssh_list(self) -> dict:
        p = subprocess.run([self.ssh_add_exe(), "-l"], capture_output=True,
                           creationflags=CREATE_NO_WINDOW)
        out, err = dec(p.stdout), dec(p.stderr)
        keys = []
        for line in out.replace("\r\n", "\n").split("\n"):
            # 只认真正的密钥行：<位数> <指纹算法>:<指纹> <注释>
            if re.match(r"^\s*\d+\s+(SHA256|MD5):\S+", line):
                keys.append(line.strip())
        return {"count": len(keys), "keys": keys,
                "note": "" if keys else (err.strip() or "agent 里没有钥匙")}

    def ssh_clear(self) -> dict:
        p = subprocess.run([self.ssh_add_exe(), "-D"], capture_output=True,
                           creationflags=CREATE_NO_WINDOW)
        return {"rc": p.returncode,
                "stdout": dec(p.stdout).strip(),
                "stderr": dec(p.stderr).strip()}

    def ssh_load(self, entry: str, attachment: str | None = None) -> dict:
        """把 kdbx 附件里的私钥载入 agent，然后立刻抹掉临时文件。"""
        items = self.attachments(entry)
        if not items:
            raise KeyError("该条目没有附件（私钥要作为附件存进 kdbx）")
        names = [a["name"] for a in items]
        if attachment:
            if attachment not in names:
                raise KeyError(f"没有名为 {attachment!r} 的附件；可选: {names}")
            name = attachment
        elif len(items) == 1:
            name = names[0]
        else:
            raise KeyError(f"条目有 {len(items)} 个附件，请用 attachment 指定: {names}")

        before = set(self.ssh_list()["keys"])
        tmp = Path(tempfile.gettempdir()) / f"kp-{secrets.token_hex(8)}.key"
        try:
            rc, out, err = self._run(
                ["attachment-export", "-q", *self.unlock, self.db, entry, name, str(tmp)]
            )
            if rc != 0:
                raise RuntimeError(err.strip() or f"导出附件失败 rc={rc}")
            # Windows OpenSSH 拒绝"别人可读"的私钥 → 去继承、只给本人
            user = os.environ.get("USERNAME") or ""
            if os.name == "nt" and user:
                try:
                    subprocess.run(
                        ["icacls", str(tmp), "/inheritance:r", "/grant:r", f"{user}:F"],
                        capture_output=True, timeout=15, creationflags=CREATE_NO_WINDOW,
                    )
                except (OSError, subprocess.SubprocessError):
                    pass
            cmd = [self.ssh_add_exe()]
            life = int(self.ssh_cfg.get("lifetime_sec") or 0)
            if life > 0:
                cmd += ["-t", str(life)]
            cmd.append(str(tmp))
            p = subprocess.run(cmd, capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW)
            add_out, add_err = dec(p.stdout), dec(p.stderr)
            if p.returncode != 0:
                raise RuntimeError((add_err or add_out).strip()
                                   or f"ssh-add 失败 rc={p.returncode}")
        finally:
            secure_unlink(tmp)

        after = self.ssh_list()["keys"]
        return {"ok": True, "entry": entry, "attachment": name,
                "added": [k for k in after if k not in before],
                "total": len(after), "tmp_removed": not tmp.exists()}


# ---------------------------------------------------------------- 参数校验

def validate_argv(cfg: dict, argv: list[str]) -> str | None:
    ex = cfg["exec"]
    allowed = {prog_key(c) for c in ex["allowed_commands"] if isinstance(c, str) and c.strip()}
    if not argv:
        return "argv 不能为空"
    raw_name = str(argv[0]).strip()
    if not raw_name or raw_name.startswith("-"):
        return "argv[0] 必须是命令名"
    # The model may choose WHICH allowlisted command to run, never WHERE the
    # executable lives. No paths, drive letters, separators or NULs.
    if any(ch in raw_name for ch in ("/", "\\", ":", "\x00")):
        return "argv[0] 只能是命令名（如 curl），不允许带路径/盘符"
    prog = prog_key(raw_name)
    if prog not in allowed:
        return f"命令 {prog!r} 不在白名单 {sorted(allowed)} 内（解释器一律禁止）"
    denied_flags = set(ex.get("denied_flags", []))
    denied_subs = [str(s).lower() for s in ex.get("denied_substrings", [])]
    if prog == "ssh":
        denied_subs.append("proxyjump")
    # 组合短参数（curl -sv / -sK）会绕过精确匹配，必须逐字符检查
    denied_short = {
        f[1] for f in denied_flags
        if len(f) == 2 and f.startswith("-") and not f.startswith("--")
    }
    for a in argv[1:]:
        if "\x00" in a:
            return "参数含 NUL"
        if prog == "curl" and a.startswith("--"):
            head = a.split("=", 1)[0].lower()
            if head in CURL_DENIED_LONG or head.startswith("--proxy"):
                return f"curl 选项 {head!r} 被禁止（会改变目标主机或跟随重定向）"
        if prog == "curl" and a.startswith("-") and not a.startswith("--") and len(a) > 1:
            hit_curl = sorted(set(a[1:]) & CURL_DENIED_SHORT)
            if hit_curl:
                return f"curl 参数 {a!r} 含被禁止的短选项 {hit_curl}（代理/跟随重定向）"
        if prog == "ssh" and (a in ("-J", "--jump") or a.startswith("-J") or a.startswith("--jump")):
            return "ssh 的跳板选项 -J/--jump 被禁止"
        if prog == "ssh" and (a == "-F" or a.startswith("-F") or a.startswith("--config")):
            return "ssh 的 -F 配置文件选项被禁止（可能通过 ProxyCommand 绕过目标策略）"
        if prog in ("mysql", "psql") and a.startswith("--"):
            db_head = a.split("=", 1)[0].lower()
            if prog == "mysql" and (db_head.startswith("--defaults-") or db_head in ("--login-path", "--protocol")):
                return f"mysql 选项 {db_head!r} 被禁止（可能从配置文件/登录路径改目标）"
            if prog == "psql" and db_head == "--service":
                return "psql 的 --service 选项被禁止（可能从服务文件改目标）"
        if a in denied_flags:
            return f"参数 {a!r} 被禁止（会回显凭据）"
        if a.startswith("-") and "=" in a:
            head = a.split("=", 1)[0]
            if head in denied_flags:
                return f"参数 {head!r} 被禁止（会回显凭据）"
        if a.startswith("-") and not a.startswith("--") and len(a) > 2:
            hit = sorted(set(a[1:]) & denied_short)
            if hit:
                return f"参数 {a!r} 含被禁止的短选项 {hit}（会回显凭据）"
        low = a.lower()
        for s in denied_subs:
            if s in low:
                return f"参数含被禁止的片段 {s!r}"
    return None


# ---------------------------------------------------------------- HTTP 服务

class Broker:
    def __init__(self, cfg: dict, vault: Vault, token: str, approver=None):
        self.cfg = cfg
        self.vault = vault
        self.token = token
        self.started = time.time()
        self.host = cfg.get("host", "127.0.0.1")
        self.port = int(cfg.get("port", 18765))
        self.httpd = None          # serve() 时注入，供 /shutdown 用
        self.approver = approver or default_approver
        self.grants: set[tuple] = set()     # 「锁定前一直允许」的 (entry, host, action)
        self.pending: dict[str, dict] = {}  # 等待 DSH 审批卡回答的请求
        self.approval_history: list[dict] = []   # 最近已决审批（内存，最多 100 条）
        self.pending_lock = threading.Lock()
        self.authority_lock = threading.RLock()  # grants + vault status transitions
        self.last_activity = time.monotonic()
        self.unlock_failures = 0
        self.lockout_until = 0.0
        self._guard_clock: tuple[float, float] | None = None

    # -- 活动 / 空闲自动锁定 ----------------------------------------
    def touch(self) -> None:
        self.last_activity = time.monotonic()

    def auto_lock_if_idle(self, now: float | None = None) -> bool:
        minutes = float((self.cfg.get("security") or {}).get("idle_lock_minutes", 0) or 0)
        if minutes <= 0 or self.vault.is_locked():
            return False
        now = time.monotonic() if now is None else now
        if now - self.last_activity >= minutes * 60:
            return self.lock_now("idle", idle_minutes=minutes)
        return False

    def lock_now(self, reason: str, **extra) -> bool:
        """Lock the vault and drop derived authority (grants, pending approvals)."""
        with self.authority_lock:
            if self.vault.is_locked():
                return False
            if not self.vault.lock():
                return False
            self.grants.clear()
            self.deny_all_approvals()
        audit({"action": "auto-lock", "reason": reason, **extra})
        return True

    def check_session_guards(self, now_wall: float | None = None,
                             now_mono: float | None = None) -> bool:
        """Optional lock-screen / resume auto-lock (Windows, best effort).

        `lock_on_lock_screen` checks the input desktop every poll. `lock_on_resume`
        compares wall-clock and monotonic elapsed time: a large gap means the
        machine was suspended while this process was not scheduled.
        """
        sec = self.cfg.get("security") or {}
        if self.vault.is_locked():
            self._guard_clock = None
            return False
        now_w = time.time() if now_wall is None else now_wall
        now_m = time.monotonic() if now_mono is None else now_mono
        prev = self._guard_clock
        self._guard_clock = (now_w, now_m)
        if sec.get("lock_on_lock_screen") and windows_desktop_locked() is True:
            return self.lock_now("session-lock")
        if sec.get("lock_on_resume") and prev is not None:
            slept = (now_w - prev[0]) - (now_m - prev[1])
            # 系统睡眠期间 monotonic 通常停走，而 wall clock 继续走；
            # 差值超过阈值说明发生过睡眠/休眠（普通轮询抖动远小于该值）。
            if slept > 30:
                return self.lock_now("resume", slept_sec=round(slept, 1))
        return False

    # -- 配置热加载（插件改 config.json 后调用；策略/空闲锁/换库）--------
    def reload_config(self) -> dict:
        """重新读取 config.json。仅 policy/security/exec/http 等热字段生效；
        若 database 或 keepassxc_cli 变了则重建 Vault 并锁定（需用新库主密码解锁）。"""
        path = Path(self.cfg.get("_config_path") or (HERE / "config.json"))
        new = load_config(path)
        # A --database CLI override (used by per-plugin config.database) is an
        # immutable runtime override: policy hot-reload must not silently switch
        # back to the database path stored in config.json, lock the vault or
        # delete its DPAPI blob.
        db_override = self.cfg.get("_database_override")
        if db_override:
            new["database"] = db_override
            new["_database_override"] = db_override
        new["_config_path"] = str(path)
        new["host"] = self.host
        new["port"] = self.port
        old_db = os.path.normcase(os.path.abspath(str(self.vault.db)))
        new_db = os.path.normcase(os.path.abspath(str(new["database"])))
        same = (old_db == new_db and
                os.path.normcase(str(new.get("keepassxc_cli") or "")) == os.path.normcase(str(self.vault.cli)))
        if not same:
            if not os.path.isfile(new["database"]):
                raise ValueError(f"凭证库文件不存在：{new['database']}")
            if not os.path.isfile(new["keepassxc_cli"]):
                raise ValueError(f"keepassxc-cli 不存在：{new['keepassxc_cli']}")
        old_vault = self.vault
        if not same:
            with self.authority_lock:
                self.deny_all_approvals()
                self.grants.clear()
                self.vault = Vault(new, list(old_vault.unlock), None)   # 新库默认锁定
            try:
                if MASTER_FILE.exists():
                    MASTER_FILE.unlink()        # 旧库的 DPAPI 绑定已失效，清掉
            except OSError:
                pass
        else:
            # 同一个库：保持解锁状态，只刷新会影响执行的可调项
            old_vault.ssh_cfg = new.get("ssh", {}) or {}
            old_vault.overrides = new.get("command_overrides", {}) or {}
            old_vault.cli = new["keepassxc_cli"]
            old_vault.db = new["database"]
        self.cfg = new
        self.touch()
        return {"vaultChanged": not same, "locked": self.vault.is_locked(),
                "database": self.vault.db, "remembered": MASTER_FILE.exists()}

    # -- 待审批队列（policy.approval_mode = "dsh" 时由 DSH 插件弹卡片）----
    def queue_approval(self, entry: str, action: str, host: str, detail: str, timeout: int) -> str:
        aid = secrets.token_hex(6)
        ev = threading.Event()
        item = {"id": aid, "entry": entry, "action": action, "host": host,
                "detail": (detail or "")[:400], "created": time.time(),
                "timeout": int(timeout), "event": ev, "decision": None}
        with self.pending_lock:
            self.pending[aid] = item
        try:
            ev.wait(max(1, int(timeout)))
        finally:
            with self.pending_lock:
                decision = item.get("decision")
                self.pending.pop(aid, None)
                if decision is None:
                    decision = "timeout"
                self._record_approval_history(item, str(decision))
        return str(decision) if decision in ("once", "until_lock", "deny") else "deny"

    def list_approvals(self) -> list[dict]:
        with self.pending_lock:
            return [{k: v for k, v in it.items() if k != "event"} for it in self.pending.values()]

    def _record_approval_history(self, item: dict, decision: str) -> None:
        rec = {
            "id": item.get("id"), "entry": item.get("entry"),
            "action": item.get("action"), "host": item.get("host"),
            "detail": item.get("detail", ""), "created": item.get("created"),
            "timeout": item.get("timeout"), "decision": decision,
            "decided_at": time.time(),
        }
        self.approval_history.append(rec)
        if len(self.approval_history) > 100:
            self.approval_history = self.approval_history[-100:]

    def list_approval_history(self, limit: int = 30) -> list[dict]:
        """已决审批（最新在前）。包含 once / until_lock / deny / timeout。"""
        with self.pending_lock:
            return list(reversed(self.approval_history[-max(1, int(limit)):]))

    def list_grants(self) -> list[dict]:
        with self.authority_lock:
            return [{"entry": e, "host": h, "action": a} for (e, h, a) in sorted(self.grants)]

    def revoke_grants(self, entry: str, host: str, action: str | None = None) -> int:
        target_host = norm_host(host)
        with self.authority_lock:
            removed = [g for g in list(self.grants)
                       if g[0] == entry and g[1] == target_host and (not action or g[2] == action)]
            for g in removed:
                self.grants.discard(g)
        if removed:
            audit({"action": "grants-revoke", "entry": entry, "host": target_host,
                   "op": action or "", "count": len(removed)})
        return len(removed)

    def decide_approval(self, aid: str, choice: str) -> bool:
        if choice not in ("once", "until_lock", "deny"):
            return False
        with self.pending_lock:
            it = self.pending.get(aid)
            if not it or it.get("decision") is not None:
                return False
            it["decision"] = choice
            it["event"].set()
            return True

    def deny_all_approvals(self) -> None:
        with self.pending_lock:
            for it in self.pending.values():
                if it.get("decision") is None:
                    it["decision"] = "deny"
                    it["event"].set()

    # -- 配置快照 / 热更新（仅策略与安全字段，不允许改密码库路径）------
    def settings_snapshot(self) -> dict:
        pol = self.cfg.get("policy") or {}
        sec = self.cfg.get("security") or {}
        return {
            "policy": {
                "host_enforcement": pol.get("host_enforcement", "off"),
                "approve_unknown_hosts": bool(pol.get("approve_unknown_hosts")),
                "approval_mode": pol.get("approval_mode", "tk"),
                "approval_timeout_sec": int(pol.get("approval_timeout_sec", 45) or 45),
                "entry_hosts": dict(pol.get("entry_hosts") or {}),
                "default_allow_hosts": list(pol.get("default_allow_hosts") or []),
            },
            "security": {
                "idle_lock_minutes": float(sec.get("idle_lock_minutes", 0) or 0),
                "auto_unlock": bool(sec.get("auto_unlock", True)),
                "require_hello": bool(sec.get("require_hello", False)),
                "unlock_max_attempts": int(sec.get("unlock_max_attempts", 5) or 5),
                "unlock_lockout_sec": int(sec.get("unlock_lockout_sec", 60) or 60),
                "lock_on_lock_screen": bool(sec.get("lock_on_lock_screen", False)),
                "lock_on_resume": bool(sec.get("lock_on_resume", False)),
            },
            "grants": self.list_grants(),
        }

    @staticmethod
    def _validated_host_list(raw: object) -> list[str]:
        if not isinstance(raw, list):
            raise ValueError("主机列表必须是数组")
        if len(raw) > 200:
            raise ValueError("主机列表过长（最多 200 项）")
        out: list[str] = []
        for value in raw:
            if not isinstance(value, str):
                raise ValueError("主机必须是字符串")
            s = value.strip().lower()
            if not s:
                continue
            if "://" in s or "/" in s or "\\" in s or any(ch.isspace() for ch in s):
                raise ValueError(f"主机格式不合法（只填 hostname，不要带协议/路径）：{value}")
            h = norm_host(s)
            if not h or len(h) > 253:
                raise ValueError(f"主机格式不合法：{value}")
            if h not in out:
                out.append(h)
        return out

    def update_settings(self, patch: dict) -> dict:
        """校验并保存策略/安全字段到 config.json，然后热重载。

        仅接受 policy / security 中列出的白名单字段；database / keepassxc_cli
        等路径字段不在此接口，避免 UI 误改到凭证库。
        """
        if not isinstance(patch, dict):
            raise ValueError("请求必须是 JSON 对象")
        allowed = {
            "host_enforcement", "approve_unknown_hosts", "approval_mode",
            "approval_timeout_sec", "idle_lock_minutes", "entry_hosts",
            "default_allow_hosts", "lock_on_lock_screen", "lock_on_resume",
        }
        unknown = set(patch) - allowed
        if unknown:
            raise ValueError("不支持的配置项：" + ", ".join(sorted(unknown)))

        pol = self.cfg.get("policy") or {}
        sec = self.cfg.get("security") or {}
        new_pol: dict = {}
        new_sec: dict = {}
        if "host_enforcement" in patch:
            v = patch["host_enforcement"]
            if v not in ("off", "enforce"):
                raise ValueError("host_enforcement 只能是 off 或 enforce")
            new_pol["host_enforcement"] = v
        if "approve_unknown_hosts" in patch:
            if not isinstance(patch["approve_unknown_hosts"], bool):
                raise ValueError("approve_unknown_hosts 必须是布尔值")
            new_pol["approve_unknown_hosts"] = patch["approve_unknown_hosts"]
        if "approval_mode" in patch:
            v = patch["approval_mode"]
            if v not in ("tk", "dsh"):
                raise ValueError("approval_mode 只能是 tk 或 dsh")
            new_pol["approval_mode"] = v
        if "approval_timeout_sec" in patch:
            try:
                timeout = int(patch["approval_timeout_sec"])
            except (TypeError, ValueError):
                raise ValueError("approval_timeout_sec 必须是整数")
            if timeout < 5 or timeout > 600:
                raise ValueError("approval_timeout_sec 需在 5~600 秒之间")
            new_pol["approval_timeout_sec"] = timeout
        if "default_allow_hosts" in patch:
            new_pol["default_allow_hosts"] = self._validated_host_list(patch["default_allow_hosts"])
        if "entry_hosts" in patch:
            raw_map = patch["entry_hosts"]
            if not isinstance(raw_map, dict):
                raise ValueError("entry_hosts 必须是对象")
            if len(raw_map) > 1000:
                raise ValueError("entry_hosts 条目过多")
            cleaned: dict[str, list[str]] = {}
            for entry, hosts in raw_map.items():
                if not isinstance(entry, str) or not entry.strip():
                    raise ValueError("entry_hosts 的条目名必须是非空字符串")
                if len(entry) > 300:
                    raise ValueError("entry_hosts 的条目名过长")
                host_list = self._validated_host_list(hosts)
                if host_list:
                    cleaned[entry.strip()] = host_list
            new_pol["entry_hosts"] = cleaned
        if "idle_lock_minutes" in patch:
            try:
                minutes = float(patch["idle_lock_minutes"])
            except (TypeError, ValueError):
                raise ValueError("idle_lock_minutes 必须是数字")
            if not (0 <= minutes <= 1440):
                raise ValueError("idle_lock_minutes 需在 0~1440 分钟之间")
            new_sec["idle_lock_minutes"] = round(minutes, 2)
        for key in ("lock_on_lock_screen", "lock_on_resume"):
            if key in patch:
                if not isinstance(patch[key], bool):
                    raise ValueError(f"{key} 必须是布尔值")
                new_sec[key] = patch[key]

        cfg_path = Path(self.cfg.get("_config_path") or (HERE / "config.json"))
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        raw_pol = raw.setdefault("policy", {})
        raw_sec = raw.setdefault("security", {})
        raw_pol.update(new_pol)
        raw_sec.update(new_sec)
        # 保留原配置的无关注释不可能（JSON 没有注释）；先备份再原子替换。
        try:
            import shutil
            shutil.copyfile(cfg_path, cfg_path.with_name(cfg_path.name + ".bak"))
        except OSError:
            pass
        tmp = cfg_path.with_name(cfg_path.name + f".tmp-{os.getpid()}")
        tmp.write_text(json.dumps(raw, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        try:
            os.replace(tmp, cfg_path)
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        res = self.reload_config()
        return {"ok": True, **res, **self.settings_snapshot()}

    # -- 审计派生：最近使用时间 / 解锁时间 ---------------------------------
    def usage_index(self, max_lines: int = 5000) -> dict:
        """Read recent audit lines and derive per-entry last-use metadata.

        This never touches secrets: audit records only contain action, entry
        name, status and timestamps. The file is bounded to the last N lines.
        """
        from collections import deque
        entries: dict[str, dict] = {}
        last_unlock: float | None = None
        try:
            with AUDIT_FILE.open("r", encoding="utf-8") as f:
                lines = deque(f, maxlen=max_lines)
        except OSError:
            lines = deque()
        for ln in lines:
            try:
                rec = json.loads(ln)
            except (json.JSONDecodeError, TypeError):
                continue
            ts = rec.get("ts")
            try:
                epoch = time.mktime(time.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")) if isinstance(ts, str) else None
            except (ValueError, OverflowError):
                epoch = None
            action = rec.get("action")
            if action in ("unlock", "unlock+remember") and rec.get("ok") and isinstance(ts, str):
                if last_unlock is None or ts > last_unlock:
                    last_unlock = ts
            entry = rec.get("entry")
            # Only real credential uses count toward "last used / use count".
            # Approvals, revokes, panel auto-TOTP and policy/audit actions do not.
            if (action in ("http", "exec", "ssh-load") and isinstance(entry, str) and entry
                    and not rec.get("blocked") and not rec.get("error")):
                cur = entries.setdefault(entry, {"count": 0, "last_used": "", "last_action": ""})
                cur["count"] += 1
                if isinstance(ts, str) and ts >= cur["last_used"]:
                    cur["last_used"] = ts
                    cur["last_action"] = action or ""
        return {"entries": entries, "last_unlock": last_unlock}

    def describe_items(self, items: list[dict]) -> list[dict]:
        usage = self.usage_index()["entries"]
        out: list[dict] = []
        for r in items:
            row = dict(r)
            path = str(row.get("path") or "")
            row["allowed_hosts"] = sorted(self.allowed_hosts(path))
            u = usage.get(path) or {}
            row["last_used"] = u.get("last_used") or None
            row["use_count"] = u.get("count", 0)
            out.append(row)
        return out

    # -- 目标主机策略（白名单 / 未知主机审批）-----------------------
    def allowed_hosts(self, entry: str) -> set[str]:
        """该条目允许访问的主机：条目 URL 的 host + config.policy.entry_hosts + default_allow_hosts。"""
        pol = self.cfg.get("policy") or {}
        allow = {norm_host(h) for h in (pol.get("default_allow_hosts") or []) if norm_host(h)}
        by_entry = pol.get("entry_hosts") or {}
        names = [entry]
        try:
            item = self.vault.find_item(entry)
        except Exception:
            item = None
        if item:
            names += [item.get("title") or "", item.get("path") or ""]
            if url_host(item.get("url") or ""):
                allow.add(url_host(item.get("url") or ""))
        for nm in names:
            for h in (by_entry.get(nm) or []):
                if norm_host(h):
                    allow.add(norm_host(h))
        return allow

    def authorize_host(self, entry: str, host: str, action: str, detail: str = "") -> tuple[bool, str | None]:
        """返回 (allowed, reason)。已知 host 放行；未知 host 按配置：审批 → 拒绝 → 放行。"""
        pol = self.cfg.get("policy") or {}
        h = norm_host(host)
        if not h:
            return True, None
        grant_key = (entry, h, action)
        with self.authority_lock:
            if h in self.allowed_hosts(entry) or grant_key in self.grants:
                return True, None
        if pol.get("approve_unknown_hosts"):
            timeout = int(pol.get("approval_timeout_sec", 45) or 45)
            try:
                if str(pol.get("approval_mode", "tk") or "tk").lower() == "dsh":
                    choice = self.queue_approval(entry, action, h, detail, timeout)
                else:
                    choice = self.approver(entry=entry, action=action, host=h, detail=detail, timeout=timeout)
            except Exception:
                choice = "deny"
            if choice in ("once", "until_lock"):
                with self.authority_lock:
                    # A concurrent /lock or idle lock must win: never retain or
                    # exercise an approval after the vault became locked.
                    if self.vault.is_locked():
                        audit({"action": "approve", "entry": entry, "host": h, "op": action,
                               "choice": "deny", "reason": "vault-locked-during-approval"})
                        return False, "凭证库在审批期间已锁定，本次请求被拒绝"
                    if choice == "until_lock":
                        self.grants.add(grant_key)
                audit({"action": "approve", "entry": entry, "host": h, "op": action, "choice": choice})
                return True, None
            audit({"action": "approve", "entry": entry, "host": h, "op": action, "choice": "deny"})
            return False, f"用户拒绝了「{entry}」访问 {h}（{action}）"
        if pol.get("host_enforcement") == "enforce":
            return False, (f"「{entry}」不允许访问主机 {h}："
                           "把它加进 config.json 的 policy.entry_hosts[条目名]，或设好该条目的 URL")
        return True, None


class Handler(BaseHTTPRequestHandler):
    server_version = "kp-broker/2.0"
    broker: Broker  # 由 serve() 注入

    # 静音默认访问日志（审计走 audit.log）
    def log_message(self, fmt, *args):
        pass

    # -- 输出 ------------------------------------------------------
    def _send(self, code: int, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            pass          # 客户端已断开（超时/轮询），不是错误

    # -- 鉴权 ------------------------------------------------------
    def _guard(self) -> bool:
        b = self.broker
        if self.headers.get("Origin"):            # 防浏览器 CSRF
            self._send(403, {"error": "拒绝来自浏览器的请求"})
            return False
        host = (self.headers.get("Host") or "").lower()
        if host and not (host.startswith("127.0.0.1") or host.startswith("localhost")):
            self._send(403, {"error": "Host 不被允许"})
            return False
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not hmac.compare_digest(
            auth[7:], b.token
        ):
            self._send(401, {"error": "鉴权失败"})
            return False
        if urllib.parse.urlparse(self.path).path not in ("/health", "/approvals", "/policy"):
            b.touch()
        return True

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > 1_000_000:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def _write_guard(self) -> bool:
        if not self.broker.cfg.get("write", {}).get("enabled", True):
            self._send(403, {"error": "写入已禁用（config.json 的 write.enabled=false）"})
            return False
        return True

    def _need_unlocked(self) -> bool:
        if self.broker.vault.is_locked():
            self._send(423, {"error": "凭证库已锁定：先运行 python kp.py unlock（或面板点「解锁」）"})
            return False
        return True

    # -- GET -------------------------------------------------------
    def do_GET(self):
        if not self._guard():
            return
        b = self.broker
        u = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(u.query)
        # Notes may contain passwords/keys. The HTTP API only ever exposes
        # metadata; the legacy ?notes=1 query parameter is intentionally ignored.
        want_notes = False
        if u.path not in ("/health", "/audit", "/approvals", "/policy") and not self._need_unlocked():
            return

        if u.path == "/health":
            locked = b.vault.is_locked()
            force = qs.get("count", ["0"])[0] in ("1", "true", "yes")
            n = None
            if not locked:
                try:
                    n = b.vault.entry_count()
                    if n is None or force:
                        n = len(b.vault.listing(ttl=0))     # 显式要数或还没缓存时才解密
                except Exception as e:                     # noqa: BLE001
                    self._send(500, {"ok": False, "error": str(e)})
                    return
            try:
                remembered_at = MASTER_FILE.stat().st_mtime if MASTER_FILE.exists() else None
            except OSError:
                remembered_at = None
            self._send(200, {
                "ok": True,
                "version": VERSION,
                "locked": locked,
                "entries": n,
                "database": b.vault.db,
                "database_exists": os.path.isfile(b.vault.db),
                "unlock": ("locked" if locked else
                           ("key-file" if b.vault.pw is None else "master-password(memory)")),
                "remembered": MASTER_FILE.exists(),
                "remembered_at": remembered_at,
                "unlocked_at": b.vault.unlocked_at or None,
                "uptime_sec": int(time.time() - b.started),
                "port": b.port,
                "idle_lock_minutes": float((b.cfg.get("security") or {}).get("idle_lock_minutes", 0) or 0),
                "last_activity_sec": round(time.monotonic() - b.last_activity, 1),
            })
            return

        if u.path == "/policy":
            self._send(200, {"ok": True, **b.settings_snapshot()})
            return

        if u.path == "/totp":
            entry = (qs.get("entry", [""])[0] or "").strip()
            if not entry:
                self._send(400, {"error": "缺少 entry"})
                return
            try:
                res = b.vault.totp(entry)
            except ValueError as e:
                self._send(400, {"error": str(e)})
                return
            except KeyError as e:
                self._send(404, {"error": str(e)})
                return
            except VaultLocked as e:
                self._send(423, {"error": str(e)})
                return
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            audit({"action": "totp", "entry": entry})
            self._send(200, {"entry": entry, **res})
            return

        if u.path == "/audit":
            try:
                tail = int(qs.get("tail", ["20"])[0] or 20)
            except ValueError:
                tail = 20
            tail = max(1, min(tail, 1000))
            action_filter = (qs.get("action", [""])[0] or "").strip().lower()
            entry_filter = (qs.get("entry", [""])[0] or "").strip().lower()
            items: list[dict] = []
            try:
                with AUDIT_FILE.open("r", encoding="utf-8") as f:
                    lines = f.read().splitlines()
                matching: list[dict] = []
                for ln in lines:
                    try:
                        rec = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if action_filter and str(rec.get("action") or "").lower() != action_filter:
                        continue
                    if entry_filter and entry_filter not in str(rec.get("entry") or "").lower():
                        continue
                    matching.append(rec)
                items = matching[-tail:]
            except OSError:
                pass
            self._send(200, {"count": len(items), "items": items})
            return

        if u.path == "/approvals":
            items = b.list_approvals()
            self._send(200, {
                "count": len(items),
                "items": items,
                "history": b.list_approval_history(),
                "grants": b.list_grants(),
            })
            return

        if u.path == "/attachments":
            entry = (qs.get("entry", [""])[0] or "").strip()
            if not entry:
                self._send(400, {"error": "缺少 entry"})
                return
            try:
                items = b.vault.attachments(entry)
            except KeyError as e:
                self._send(404, {"error": str(e)})
                return
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            self._send(200, {"entry": entry, "count": len(items), "items": items})
            return

        if u.path == "/ssh-list":
            try:
                res = b.vault.ssh_list()
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            self._send(200, res)
            return

        if u.path in ("/list", "/search"):
            kw = (qs.get("q", [""])[0] or "").strip().lower()
            fresh = qs.get("fresh", ["0"])[0] in ("1", "true", "yes")
            try:
                items = b.vault.listing(want_notes, ttl=0 if fresh else 300)
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            if not want_notes:
                # 备注里可能藏着密码/密钥，默认绝不下发
                items = [{k: v for k, v in r.items() if k != "notes"} for r in items]
            if u.path == "/search" and kw:
                items = [
                    r for r in items
                    if kw in (r["path"] + " " + r["title"] + " " + r["username"]
                              + " " + r["url"]).lower()
                ]
            try:
                items = b.describe_items(items)
            except Exception:                                  # noqa: BLE001
                # 元数据（允许主机/最近使用）失败不应让条目列表不可用。
                pass
            audit({"action": u.path.lstrip("/"), "q": kw, "n": len(items),
                   "notes": want_notes})
            self._send(200, {"count": len(items), "items": items})
            return

        self._send(404, {"error": f"未知路径 {u.path}"})

    # -- POST ------------------------------------------------------
    def do_POST(self):
        if not self._guard():
            return
        b = self.broker
        u = urllib.parse.urlparse(self.path)
        body = self._body()

        # 不需要解锁的端点：解锁/锁定/忘记/退出/校验审计
        if u.path not in ("/unlock", "/lock", "/forget", "/shutdown", "/audit/verify",
                          "/approvals/decide", "/reload", "/policy", "/grants/revoke"):
            if not self._need_unlocked():
                return

        if u.path == "/policy":
            try:
                res = b.update_settings(body)
            except Exception as e:                         # noqa: BLE001
                audit({"action": "policy-save", "ok": False, "error": str(e)})
                self._send(400, {"ok": False, "error": str(e)})
                return
            changed = {}
            for sec_name in ("policy", "security"):
                changed[sec_name] = {
                    k: v for k, v in (res.get(sec_name) or {}).items()
                    if k in ("host_enforcement", "approve_unknown_hosts", "approval_mode",
                             "idle_lock_minutes", "lock_on_lock_screen", "lock_on_resume")
                }
            audit({"action": "policy-save", "ok": True, "changed": changed})
            self._send(200, res)
            return

        if u.path == "/grants/revoke":
            entry = str(body.get("entry") or "").strip()
            host = str(body.get("host") or "").strip()
            action = str(body.get("action") or "").strip() or None
            if not entry or not host:
                self._send(400, {"ok": False, "error": "缺少 entry 或 host"})
                return
            removed = b.revoke_grants(entry, host, action)
            self._send(200, {"ok": True, "removed": removed, "grants": b.list_grants()})
            return

        if u.path == "/reload":
            try:
                res = b.reload_config()
            except Exception as e:                         # noqa: BLE001
                audit({"action": "reload", "ok": False, "error": str(e)})
                self._send(400, {"ok": False, "error": str(e)})
                return
            audit({"action": "reload", "ok": True, "vaultChanged": res.get("vaultChanged")})
            self._send(200, {"ok": True, **res})
            return

        if u.path == "/approvals/decide":
            aid = str(body.get("id", "")).strip()
            choice = str(body.get("choice", "")).strip().lower()
            ok = b.decide_approval(aid, choice)
            audit({"action": "approve-decide", "id": aid, "choice": choice, "ok": ok})
            if ok:
                self._send(200, {"ok": True})
            else:
                self._send(404, {"ok": False, "error": "审批不存在、已处理或 choice 非法"})
            return

        if u.path == "/unlock":
            pw = str(body.get("password") or "")
            remember = bool(body.get("remember", False))
            sec = b.cfg.get("security") or {}
            now = time.time()
            if b.lockout_until and now < b.lockout_until:
                self._send(429, {"error": f"尝试过多，请 {int(b.lockout_until - now) + 1} 秒后再试"})
                return
            if b.vault.is_locked() or remember:
                if not pw:
                    self._send(400, {"error": "缺少 password"})
                    return
                try:
                    b.vault.do_unlock(pw, force_verify=remember)
                except Exception:                          # noqa: BLE001
                    b.unlock_failures += 1
                    maxa = int(sec.get("unlock_max_attempts", 5) or 5)
                    if b.unlock_failures >= maxa:
                        b.lockout_until = time.time() + int(sec.get("unlock_lockout_sec", 60) or 60)
                        b.unlock_failures = 0
                    audit({"action": "unlock", "ok": False})
                    self._send(401, {"error": "主密码错误或凭证库无法解锁"})
                    return
                b.unlock_failures = 0
                b.lockout_until = 0.0
            remembered = False
            if remember and pw:
                try:
                    import kp_win
                    blob = kp_win.protect(pw, _dpapi_entropy(b.vault.db))
                    STATE_DIR.mkdir(parents=True, exist_ok=True)
                    MASTER_FILE.write_bytes(blob)
                    remembered = True
                except Exception as e:                     # noqa: BLE001
                    audit({"action": "remember", "ok": False, "error": str(e)})
                    self._send(500, {"error": f"解锁成功，但记住主密码失败：{e}"})
                    return
            audit({"action": "unlock+remember" if remember else "unlock", "ok": True})
            self._send(200, {"ok": True, "locked": b.vault.is_locked(),
                             "remembered": remembered or MASTER_FILE.exists()})
            return

        if u.path == "/lock":
            with b.authority_lock:
                changed = b.vault.lock()
                b.grants.clear()
                b.deny_all_approvals()
            audit({"action": "lock", "changed": changed})
            self._send(200, {"ok": True, "locked": b.vault.is_locked(),
                             "note": "" if changed else "密钥文件库（--no-password）没有可锁的秘密"})
            return

        if u.path == "/forget":
            try:
                if MASTER_FILE.exists():
                    MASTER_FILE.unlink()
            except OSError as e:
                self._send(500, {"error": str(e)})
                return
            audit({"action": "forget"})
            self._send(200, {"ok": True, "remembered": False})
            return

        if u.path == "/audit/verify":
            res = verify_audit()
            audit({"action": "audit-verify", "ok": res.get("ok")})
            self._send(200, res)
            return

        if u.path == "/exec":
            entry = str(body.get("entry", "")).strip()
            argv = body.get("argv") or []
            use_stdin = bool(body.get("stdin_secret", False))
            if not entry:
                self._send(400, {"error": "缺少 entry"})
                return
            if entry.startswith("-"):
                self._send(400, {"error": "entry 非法"})
                return
            if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
                self._send(400, {"error": "argv 必须是字符串数组"})
                return
            problem = validate_argv(b.cfg, argv)
            if problem:
                audit({"action": "exec", "entry": entry, "argv": argv,
                       "blocked": problem})
                self._send(403, {"error": problem})
                return
            # 目标主机策略：严格解析目标；解析失败或政策开启时找不到目标 → 拒绝。
            destinations, dest_error = extract_destinations_strict(argv)
            if dest_error:
                audit({"action": "exec", "entry": entry, "argv": argv, "blocked": dest_error})
                self._send(403, {"error": dest_error})
                return
            pol = b.cfg.get("policy") or {}
            enforcing = bool(pol.get("approve_unknown_hosts")) or pol.get("host_enforcement") == "enforce"
            prog = prog_key(argv[0])
            if not destinations and (enforcing or prog == "curl"):
                why = f"无法从 {prog} 的参数确定目标主机，按 fail-closed 拒绝"
                audit({"action": "exec", "entry": entry, "argv": argv, "blocked": why})
                self._send(403, {"error": why})
                return
            for dest in destinations:
                allowed, why = b.authorize_host(entry, dest, "exec", " ".join(argv)[:400])
                if not allowed:
                    audit({"action": "exec", "entry": entry, "argv": argv, "blocked": why})
                    self._send(403, {"error": why})
                    return
            timeout = int(b.cfg["exec"].get("timeout_sec", 60))
            try:
                rc, out, err, sensitive = b.vault.run_with_secret(
                    entry, argv, use_stdin, timeout
                )
            except KeyError as e:
                audit({"action": "exec", "entry": entry, "argv": argv,
                       "error": str(e)})
                self._send(404, {"error": f"条目不存在或无密码字段: {e}"})
                return
            except VaultLocked as e:
                self._send(423, {"error": str(e)})
                return
            except Exception as e:                     # noqa: BLE001
                audit({"action": "exec", "entry": entry, "argv": argv,
                       "error": str(e)})
                self._send(500, {"error": str(e)})
                return
            out = redact_all(out, sensitive)
            err = redact_all(err, sensitive)
            audit({"action": "exec", "entry": entry, "argv": argv,
                   "rc": rc, "out_len": len(out), "err_len": len(err)})
            self._send(200, {"rc": rc, "stdout": out, "stderr": err})
            return

        if u.path == "/http":
            # 由 broker 自己发 HTTP 请求：密码放认证头，不进 argv；目标 host 受策略约束。
            entry = str(body.get("entry", "")).strip()
            url = str(body.get("url", "")).strip()
            method = str(body.get("method", "GET")).upper()
            if not entry or not url:
                self._send(400, {"error": "缺少 entry 或 url"})
                return
            if (entry.startswith("-") or not _URL_RE.match(url) or
                    method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")):
                self._send(400, {"error": "entry 非法，或只支持 http/https URL 与常见 HTTP 方法"})
                return
            host = url_host(url)
            if not host:
                self._send(400, {"error": "URL 解析不出主机"})
                return
            allowed, why = b.authorize_host(entry, host, "http", f"{method} {url}")
            if not allowed:
                audit({"action": "http", "entry": entry, "method": method, "host": host, "blocked": why})
                self._send(403, {"error": why})
                return
            try:
                secret = b.vault.secret(entry)
            except KeyError as e:
                self._send(404, {"error": f"条目不存在或无密码字段: {e}"})
                return
            except VaultLocked as e:
                self._send(423, {"error": str(e)})
                return
            username = ""
            try:
                item = b.vault.find_item(entry)
                username = (item or {}).get("username") or ""
            except Exception:
                pass
            sensitive = [secret]
            headers: dict[str, str] = {}
            raw_headers = body.get("headers") or {}
            if not isinstance(raw_headers, dict):
                self._send(400, {"error": "headers 必须是对象"})
                return
            for k, v in raw_headers.items():
                headers[str(k)] = str(v).replace("{secret}", secret).replace("{username}", username)
            auth = str(body.get("auth", "none") or "none").lower()
            if auth not in ("none", "bearer", "basic"):
                self._send(400, {"error": "auth 只能是 none / bearer / basic"})
                return
            if auth == "bearer":
                headers["Authorization"] = "Bearer " + secret
            elif auth == "basic":
                token = base64.b64encode(f"{username}:{secret}".encode("utf-8")).decode("ascii")
                headers["Authorization"] = "Basic " + token
                sensitive.append(token)
            data_bytes = None
            if body.get("body") is not None:
                if body.get("body_base64"):
                    try:
                        data_bytes = base64.b64decode(str(body["body"]))
                    except Exception:
                        self._send(400, {"error": "body_base64 不是合法 base64"})
                        return
                    sensitive.append(str(body["body"]).strip())
                else:
                    text = str(body["body"]).replace("{secret}", secret).replace("{username}", username)
                    data_bytes = text.encode("utf-8")
            hcfg = b.cfg.get("http") or {}
            try:
                timeout = int(body.get("timeout_sec") or hcfg.get("timeout_sec", 60) or 60)
            except (TypeError, ValueError):
                timeout = 60
            timeout = max(1, min(timeout, 300))
            limit = int(hcfg.get("max_response_bytes", 2_000_000) or 2_000_000)
            follow = bool(body.get("follow_redirects", False))

            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                    return None

            class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
                """Follow redirects only on the already-authorised host.

                A redirected request is a new request. Never silently send the
                credential-bearing headers/body to another host or downgrade HTTPS.
                """

                def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                    old = urllib.parse.urlsplit(req.full_url)
                    new = urllib.parse.urlsplit(newurl)
                    old_host = norm_host(old.hostname)
                    new_host = norm_host(new.hostname)
                    if new.scheme.lower() not in ("http", "https"):
                        raise urllib.error.URLError("重定向到非 http/https 目标被拒绝")
                    if not new_host or new_host != old_host:
                        raise urllib.error.URLError(f"跨主机重定向被拒绝（{new_host or '未知主机'}）")
                    if old.scheme.lower() == "https" and new.scheme.lower() == "http":
                        raise urllib.error.URLError("HTTPS 到 HTTP 的降级重定向被拒绝")
                    return super().redirect_request(req, fp, code, msg, hdrs, newurl)

            opener = urllib.request.build_opener(_SameHostRedirect() if follow else _NoRedirect())
            req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
            try:
                try:
                    resp = opener.open(req, timeout=timeout)
                except urllib.error.HTTPError as e:
                    resp = e
                status = int(getattr(resp, "status", None) or resp.getcode() or 0)
                resp_headers = list(resp.headers.items()) if resp.headers else []
                raw = resp.read(limit + 1)
                truncated = len(raw) > limit
                raw = raw[:limit]
                resp.close()
            except Exception as e:                     # noqa: BLE001
                audit({"action": "http", "entry": entry, "method": method, "host": host, "error": str(e)})
                self._send(502, {"error": f"请求失败: {e}"})
                return
            ctype = ""
            for k, v in resp_headers:
                if k.lower() == "content-type":
                    ctype = v
            m = re.search(r"charset=([\w\-]+)", ctype, re.I)
            charset = m.group(1) if m else "utf-8"
            try:
                text_out = raw.decode(charset, "replace")
            except LookupError:
                text_out = raw.decode("utf-8", "replace")
            text_out = redact_all(text_out, sensitive)
            headers_out = [[k, redact_all(v, sensitive)] for k, v in resp_headers]
            audit({"action": "http", "entry": entry, "method": method, "host": host,
                   "status": status, "out_len": len(text_out), "truncated": truncated})
            self._send(200, {"ok": True, "status": status, "headers": headers_out,
                             "body": text_out, "truncated": truncated})
            return

        if u.path == "/mkdir":
            if not self._write_guard():
                return
            try:
                res = b.vault.mkdir(str(body.get("group", "")))
            except ValueError as e:
                self._send(400, {"error": str(e)})
                return
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            audit({"action": "mkdir", "group": res["group"],
                   "created": res["created"]})
            self._send(200, res)
            return

        if u.path == "/add":
            if not self._write_guard():
                return
            try:
                res = b.vault.add_entry(
                    group=str(body.get("group", "")),
                    title=str(body.get("title", "")),
                    username=str(body.get("username", "")),
                    password=(body.get("password") or None),
                    url=str(body.get("url", "")),
                    notes=str(body.get("notes", "")),
                )
            except ValueError as e:
                self._send(400, {"error": str(e)})
                return
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            # 审计只记路径，绝不记密码
            audit({"action": "add", "path": res["path"]})
            self._send(200, res)
            return

        if u.path == "/edit":
            if not self._write_guard():
                return
            entry = str(body.get("entry", "")).strip()
            if not entry:
                self._send(400, {"error": "缺少 entry"})
                return
            kwargs = {}
            for k in ("title", "username", "url", "notes"):
                if k in body:
                    kwargs[k] = str(body[k])
            if body.get("password"):
                kwargs["password"] = str(body["password"])
            try:
                res = b.vault.edit_entry(entry, **kwargs)
            except ValueError as e:
                self._send(400, {"error": str(e)})
                return
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            audit({"action": "edit", "entry": entry, "fields": sorted(kwargs)})
            self._send(200, res)
            return

        if u.path == "/attach":
            if not self._write_guard():
                return
            entry = str(body.get("entry", "")).strip()
            path = str(body.get("path", "")).strip()
            if not entry or not path:
                self._send(400, {"error": "缺少 entry 或 path"})
                return
            try:
                res = b.vault.attach(entry, path, body.get("name"))
            except ValueError as e:
                self._send(400, {"error": str(e)})
                return
            except FileNotFoundError as e:
                self._send(404, {"error": str(e)})
                return
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            audit({"action": "attach", "entry": entry,
                   "attachment": res["attachment"], "bytes": res["bytes"]})
            self._send(200, res)
            return

        if u.path == "/ssh-load":
            entry = str(body.get("entry", "")).strip()
            att = body.get("attachment") or None
            if not entry or entry.startswith("-"):
                self._send(400, {"error": "缺少或非法 entry"})
                return
            try:
                res = b.vault.ssh_load(entry, att)
            except KeyError as e:
                audit({"action": "ssh-load", "entry": entry, "error": str(e)})
                self._send(404, {"error": str(e)})
                return
            except Exception as e:                     # noqa: BLE001
                audit({"action": "ssh-load", "entry": entry, "error": str(e)})
                self._send(500, {"error": str(e)})
                return
            audit({"action": "ssh-load", "entry": entry, "attachment": res["attachment"],
                   "total": res["total"]})
            self._send(200, res)
            return

        if u.path == "/ssh-clear":
            try:
                res = b.vault.ssh_clear()
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            audit({"action": "ssh-clear", "rc": res["rc"]})
            self._send(200, res)
            return

        if u.path == "/shutdown":
            audit({"action": "shutdown", "port": b.port})
            self._send(200, {"ok": True, "msg": "broker 正在退出"})
            if b.httpd is not None:
                threading.Thread(target=b.httpd.shutdown, daemon=True).start()
            return

        if u.path == "/index":
            path = Path(b.cfg.get("index_file") or "")
            if not path.name:
                self._send(400, {"error": "配置里没有 index_file"})
                return
            try:
                items = b.vault.listing(False, ttl=0)
            except Exception as e:                     # noqa: BLE001
                self._send(500, {"error": str(e)})
                return
            md = render_index(items, b.vault.db)
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(md, encoding="utf-8")
            except OSError as e:
                self._send(500, {"error": f"写入失败: {e}"})
                return
            audit({"action": "index", "file": str(path), "n": len(items)})
            self._send(200, {"ok": True, "file": str(path), "count": len(items)})
            return

        self._send(404, {"error": f"未知路径 {u.path}"})


def render_index(items: list[dict], db: str) -> str:
    lines = [
        "---",
        "title: 凭证索引（自动生成，不含密码）",
        "tags: [凭证, 索引, 保险箱]",
        f"updated: {time.strftime('%Y-%m-%d')}",
        "source: kp-broker.py /index",
        "status: stable",
        "---",
        "",
        "# 凭证索引",
        "",
        "> **本文件由 kp-broker 自动生成，只含条目名 / 用户名 / URL，不含任何密码。**",
        "> 用途：让 AI 知道「有哪些账号」，用于回答「我有哪些账号」「这个系统该用哪个账号」类问题。",
        "> 密码一律通过 `kp exec` 由 broker 注入，AI 不可见。",
        f"> 库文件：`{db}`",
        "",
        "| # | 条目 | 用户名 | URL |",
        "|---|------|--------|-----|",
    ]
    for i, r in enumerate(items, 1):
        def cell(s: str) -> str:
            return (s or "").replace("|", "\\|").replace("\n", " ").strip()
        lines.append(
            f"| {i} | {cell(r['path'])} | {cell(r['username'])} | {cell(r['url'])} |"
        )
    lines += ["", f"共 {len(items)} 条。", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- 启动

def load_config(path: Path) -> dict:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    # 相对路径默认按 config.json 所在目录解析；显式 paths_root 可指向仓库根
    # （例如 broker/config.json 里写 "paths_root": ".."）。旧布局可设环境变量
    # KP_WORKSPACE_ROOT 指回工作区根。支持 ~ 与环境变量。
    base = path.resolve().parent
    paths_root = cfg.get("paths_root")
    if isinstance(paths_root, str) and paths_root.strip():
        root = (base / os.path.expanduser(os.path.expandvars(paths_root))).resolve()
    elif os.environ.get("KP_WORKSPACE_ROOT"):
        root = Path(os.environ["KP_WORKSPACE_ROOT"]).resolve()
    else:
        root = base
    for key in ("database", "index_file", "keepassxc_cli"):
        v = cfg.get(key)
        if isinstance(v, str) and v:
            v = os.path.expanduser(os.path.expandvars(v))
            if not Path(v).is_absolute() and ":" not in v[:3]:
                cfg[key] = str(root / v)
            else:
                cfg[key] = v
    cli = cfg.get("keepassxc_cli")
    if isinstance(cli, str) and cli and not os.path.isfile(cli):
        import shutil as _shutil
        found = _shutil.which(cli)
        if found:
            cfg["keepassxc_cli"] = found
    cfg.setdefault("host", "127.0.0.1")
    cfg.setdefault("port", 18765)
    cfg.setdefault("exec", {})
    cfg["exec"].setdefault("allowed_commands", ["curl", "ssh", "mysql", "psql", "sqlcmd"])
    cfg["exec"].setdefault("denied_flags", [])
    cfg["exec"].setdefault("denied_substrings", [])
    cfg["exec"].setdefault("timeout_sec", 60)
    cfg.setdefault("ssh", {})
    cfg["ssh"].setdefault("ssh_add", r"C:/Windows/System32/OpenSSH/ssh-add.exe")
    cfg["ssh"].setdefault("ssh", r"C:/Windows/System32/OpenSSH/ssh.exe")
    cfg["ssh"].setdefault("lifetime_sec", 0)
    cfg.setdefault("command_overrides", {})
    cfg.setdefault("write", {})
    cfg["write"].setdefault("enabled", True)
    cfg.setdefault("security", {})
    cfg["security"].setdefault("idle_lock_minutes", 30)       # 0=关闭；默认 30 分钟
    cfg["security"].setdefault("auto_unlock", True)           # 有 master.dpapi 时自动解锁
    cfg["security"].setdefault("require_hello", False)        # 自动解锁前要求 Windows Hello
    cfg["security"].setdefault("lock_on_lock_screen", False)  # Windows 锁屏时自动锁定（可选）
    cfg["security"].setdefault("lock_on_resume", False)       # 睡眠唤醒后自动锁定（可选）
    cfg["security"].setdefault("unlock_max_attempts", 5)
    cfg["security"].setdefault("unlock_lockout_sec", 60)
    cfg.setdefault("policy", {})
    cfg["policy"].setdefault("host_enforcement", "off")       # off | enforce
    cfg["policy"].setdefault("approve_unknown_hosts", False)  # 未知主机弹审批卡
    cfg["policy"].setdefault("approval_mode", "tk")            # tk=桌面小窗 | dsh=DSH 插件弹卡
    cfg["policy"].setdefault("approval_timeout_sec", 45)
    cfg["policy"].setdefault("entry_hosts", {})               # {"条目名或路径": ["host", ...]}
    cfg["policy"].setdefault("default_allow_hosts", [])
    cfg.setdefault("http", {})
    cfg["http"].setdefault("timeout_sec", 60)
    cfg["http"].setdefault("max_response_bytes", 2_000_000)
    return cfg


def main() -> int:
    # CI runners and Windows pipes often default to a legacy code page; force
    # UTF-8 for stdout/stderr so Chinese status/error messages never crash.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="kp-broker 凭证 broker")
    ap.add_argument("--config", default=str(HERE / "config.json"))
    ap.add_argument("--database", default=None, help="覆盖配置里的库路径")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--key-file", default=None, help="密钥文件（测试用）")
    ap.add_argument("--no-password", action="store_true", help="库无主密码")
    ap.add_argument("--password-stdin", action="store_true",
                    help="从 stdin 读主密码（脚本用）")
    args = ap.parse_args()

    cfg = load_config(Path(args.config))
    if args.database:
        cfg["database"] = args.database
        cfg["_database_override"] = args.database
    if args.port:
        cfg["port"] = args.port
    cfg["_config_path"] = str(Path(args.config).resolve())

    # 解锁材料
    unlock: list[str] = []
    if args.key_file:
        unlock += ["-k", args.key_file]
    if args.no_password:
        unlock += ["--no-password"]

    vault = Vault(cfg, unlock, None)
    unlocked_msg = ""
    if "--no-password" in unlock:
        try:
            items = vault.listing(ttl=0)                   # 一次解密，同时预热缓存
        except Exception as e:                             # noqa: BLE001
            print(f"解锁失败: {e}", file=sys.stderr)
            return 3
        unlocked_msg = f"解锁成功，共 {len(items)} 个条目（密钥文件库）。"
    else:
        master: str | None = None
        if args.password_stdin:
            master = sys.stdin.readline().rstrip("\r\n")
            if not master:
                print("主密码为空，退出。", file=sys.stderr)
                return 2
        sec = cfg.get("security") or {}
        if master is None and sec.get("auto_unlock", True) and MASTER_FILE.exists():
            try:
                import kp_win
                if sec.get("require_hello"):
                    if not kp_win.hello_available():
                        raise RuntimeError("Windows Hello 不可用（未设置 PIN/生物识别或设备不支持）")
                    if not kp_win.hello_verify("解锁 kp-broker 凭证库"):
                        raise RuntimeError("Windows Hello 验证未通过")
                master = kp_win.unprotect(MASTER_FILE.read_bytes(), _dpapi_entropy(cfg["database"]))
                print("[auto-unlock] 用已记住的主密码（DPAPI）解锁…")
            except Exception as e:                         # noqa: BLE001
                print(f"[auto-unlock] 跳过自动解锁: {e}", file=sys.stderr)
                master = None
        if master is None and not args.password_stdin and has_real_console():
            print(f"库文件: {cfg['database']}")
            print("请输入 KeePassXC 主密码（不回显、不落盘、只在本进程内存）：")
            try:
                master = getpass.getpass("主密码: ")
            except (EOFError, KeyboardInterrupt):
                print("\n已取消。", file=sys.stderr)
                return 130
        if master:
            try:
                vault.do_unlock(master, force_verify=True)
                unlocked_msg = f"解锁成功，共 {len(vault.listing(ttl=0))} 个条目。"
            except Exception as e:                         # noqa: BLE001
                if args.password_stdin:
                    print(f"解锁失败: {e}", file=sys.stderr)
                    return 3
                print(f"[auto-unlock] 已保存的主密码无法解锁（可能改过主密码）: {e}", file=sys.stderr)
                vault = Vault(cfg, unlock, None)
        if not unlocked_msg:
            unlocked_msg = "凭证库处于锁定状态：用 `python kp.py unlock` 或面板「解锁」输入主密码。"
    print(unlocked_msg)

    # token
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if TOKEN_FILE.exists():
        token = TOKEN_FILE.read_text(encoding="utf-8").strip()
    if not TOKEN_FILE.exists() or not token:
        token = secrets.token_urlsafe(32)
        TOKEN_FILE.write_text(token, encoding="utf-8")
        try:
            os.chmod(TOKEN_FILE, 0o600)
        except OSError:
            pass

    broker = Broker(cfg, vault, token)
    Handler.broker = broker
    httpd = ThreadingHTTPServer((broker.host, broker.port), Handler)
    httpd.daemon_threads = True
    broker.httpd = httpd
    # Always watch: idle_lock_minutes may be enabled later through /reload.
    def _idle_watch():
        while True:
            time.sleep(5)
            try:
                broker.auto_lock_if_idle()
                broker.check_session_guards()
            except Exception:
                pass
    threading.Thread(target=_idle_watch, daemon=True).start()

    print(f"监听 http://{broker.host}:{broker.port}  （Ctrl+C 停止）")
    print(f"审计日志: {AUDIT_FILE}")
    print(f"客户端  : python \"{HERE / 'kp.py'}\" status")
    audit({"action": "start", "db": cfg["database"], "entries": vault.entry_count(),
           "port": broker.port})
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        httpd.server_close()
        audit({"action": "stop", "port": broker.port})
    return 0


if __name__ == "__main__":
    sys.exit(main())
