#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kp —— kp-broker 的命令行客户端

    kp status                              看 broker 是否在跑
    kp stop                                让 broker 退出（清掉内存里的主密码）
    kp unlock [--remember]                 解锁（--remember 用 DPAPI 记住主密码）
    kp remember                            解锁并用 DPAPI 记住主密码
    kp lock                                立即锁定（清内存主密码，AI 调用将 423）
    kp forget                              删除已记住的主密码（master.dpapi）
    kp list                                列全部条目（条目名 / 用户名 / URL）
    kp list --json                         机器可读
    kp search <关键词>                      过滤
    kp index                               重新生成索引 Markdown（config.index_file）
    kp http <条目> <url> [--method M] [--auth bearer|basic|none] [--header 'K: V'] [--data D] [--json]
                                           broker 自己发 HTTP（密码不进 argv，响应脱敏）
    kp totp <条目> [--json]                 取当前 TOTP 一次性码（不回种子）
    kp audit [tail [N]] | kp audit verify  看审计 / 校验哈希链
    kp autostart on|off|status             登录自启快捷方式（启动文件夹，默认不启用）
    kp ssh-load <条目> [--attachment 名字]   把该条目附件里的私钥载入 ssh-agent
    kp ssh-list                            列出 agent 里的钥匙（只有公钥指纹）
    kp ssh-clear                           清空 agent（撤销所有授权）
    kp ssh -- <ssh 参数...>                 直通 Windows 自带 ssh（能走 agent）
    kp exec <条目> -- <命令...>              用该条目的密码执行命令（密码不可见，v1）
    kp exec <条目> --stdin-secret -- <命令>   密码从 stdin 传入（适合读密码的程序）

密码占位符：命令参数里写 {secret}，broker 会替换成真实密码，例如
    kp exec "某某系统" -- curl -s -H "Authorization: Bearer {secret}" https://api.example.com/me

注意：不要用 -v / --trace / --libcurl 之类会回显凭据的参数，broker 会直接拒绝。
"""
from __future__ import annotations

import json
import os
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
if os.environ.get("KP_STATE_DIR"):
    STATE_DIR = Path(os.environ["KP_STATE_DIR"])
else:
    STATE_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "kp-broker"
TOKEN_FILE = STATE_DIR / "token"
TASK_NAME = "KP-Broker-AutoStart"


def out(s: str = "") -> None:
    sys.stdout.buffer.write((s + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def err(s: str) -> None:
    sys.stderr.buffer.write((s + "\n").encode("utf-8"))
    sys.stderr.buffer.flush()


def cfg() -> dict:
    p = HERE / "config.json"
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def base() -> str:
    c = cfg()
    host = os.environ.get("KP_HOST") or c.get("host") or "127.0.0.1"
    port = os.environ.get("KP_PORT") or c.get("port") or 18765
    return f"http://{host}:{port}"


def token() -> str:
    try:
        return TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        err(f"找不到 token：{TOKEN_FILE}\nbroker 还没启动过？先跑 启动.cmd")
        sys.exit(2)


def call(path: str, payload: dict | None = None, timeout: int = 120) -> dict:
    url = base() + path
    data = None
    headers = {"Authorization": "Bearer " + token()}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method="POST" if payload is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            obj = json.loads(e.read().decode("utf-8"))
        except Exception:                              # noqa: BLE001
            obj = {"error": f"HTTP {e.code}"}
        err("错误: " + str(obj.get("error", obj)))
        sys.exit(1)
    except urllib.error.URLError as e:
        err(f"连不上 broker（{url}）：{e.reason}\n先启动：40-流程/凭证桥/启动.cmd")
        sys.exit(2)


def dw(s: str) -> int:
    """终端显示宽度（中文算 2 列），用于表格对齐。"""
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def pad(s: str, w: int) -> str:
    return s + " " * max(0, w - dw(s))


def ask_password(entry: str) -> int:
    """弹窗让用户直接输密码 → 写进 kdbx。密码不经过对话、不进命令行。"""
    try:
        import tkinter as tk
        from tkinter import simpledialog
    except ImportError:
        err("这台机器没有 tkinter，改用：printf '%s\n' \"$PW\" | kp edit \"条目\" --password-stdin")
        return 1
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    msg = ("为「" + entry + "」设置密码" + chr(10) + chr(10)
           + "直接写入 kdbx，不会进入对话记录：")
    pw = simpledialog.askstring("凭证桥 · 设置密码", msg,
                                show="*", parent=root)
    root.destroy()
    if not pw:
        out("已取消（密码未修改）")
        return 1
    r = call("/edit", payload={"entry": entry, "password": pw})
    out(f"已写入：{r.get('entry')}")
    return 0


def table(items: list[dict]) -> None:
    if not items:
        out("（无条目）")
        return
    w1 = max([dw(r["path"]) for r in items] + [4])
    w2 = max([dw(r.get("username") or "") for r in items] + [6])
    out(f"{pad('条目', w1)}  {pad('用户名', w2)}  URL")
    out(f"{'-' * w1}  {'-' * w2}  {'-' * 3}")
    for r in items:
        out(f"{pad(r['path'] or '', w1)}  {pad(r.get('username') or '', w2)}  {r.get('url') or ''}")


def _dec(b: bytes) -> str:
    for enc in ("utf-8", "gbk"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", "replace")


def autostart(args: list[str]) -> int:
    """登录时自动启动 broker：在当前用户的「启动」文件夹放一个快捷方式（无需管理员）。
    先 kp remember 才能免密；否则登录后是锁定状态，kp unlock 一次即可。"""
    import subprocess
    action = args[0] if args else "status"
    lnk = (Path(os.environ.get("APPDATA", str(Path.home())))
           / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "KP-Broker.lnk")
    if action == "status":
        ok = lnk.is_file()
        out("已启用登录自启：" + str(lnk) if ok else "未启用登录自启")
        return 0 if ok else 1
    if action == "on":
        exe = sys.executable
        if exe.lower().endswith("python.exe"):
            cand = exe[:-len("python.exe")] + "pythonw.exe"
            if os.path.isfile(cand):
                exe = cand
        env = os.environ.copy()
        env["KP_AUTOSTART_TARGET"] = exe
        env["KP_AUTOSTART_ARGS"] = f'"{(HERE / "kp-broker.py")}"'
        env["KP_AUTOSTART_WD"] = str(HERE)
        env["KP_AUTOSTART_LNK"] = str(lnk)
        ps = ("$ws = New-Object -ComObject WScript.Shell; "
              "$s = $ws.CreateShortcut($env:KP_AUTOSTART_LNK); "
              "$s.TargetPath = $env:KP_AUTOSTART_TARGET; "
              "$s.Arguments = $env:KP_AUTOSTART_ARGS; "
              "$s.WorkingDirectory = $env:KP_AUTOSTART_WD; "
              "$s.WindowStyle = 7; $s.Description = 'kp-broker credential bridge'; $s.Save()")
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           env=env, capture_output=True)
        if p.returncode != 0 or not lnk.is_file():
            err(_dec(p.stdout) + _dec(p.stderr))
            err("创建登录自启快捷方式失败")
            return 1
        out("已创建登录自启快捷方式：" + str(lnk) +
            "\n（下次登录生效；broker 优先用已记住的 DPAPI 主密码自动解锁，否则保持锁定，需要 kp unlock）")
        return 0
    if action == "off":
        if lnk.is_file():
            try:
                lnk.unlink()
            except OSError as e:
                err(str(e))
                return 1
            out("已删除登录自启快捷方式")
            return 0
        out("未启用登录自启")
        return 0
    err("用法: kp autostart on|off|status")
    return 1


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        out(__doc__.strip())
        return 0
    cmd, rest = argv[0], argv[1:]

    if cmd == "stop":
        out(json.dumps(call("/shutdown", payload={}, timeout=15),
                       ensure_ascii=False, indent=2))
        return 0

    if cmd == "status":
        h = call("/health", timeout=15)
        out(json.dumps(h, ensure_ascii=False, indent=2))
        return 0

    if cmd == "lock":
        out(json.dumps(call("/lock", payload={}), ensure_ascii=False, indent=2))
        return 0

    if cmd in ("unlock", "remember"):
        import getpass
        remember = cmd == "remember" or "--remember" in rest
        if "--password-stdin" in rest:
            pw = sys.stdin.readline().rstrip("\r\n")
        else:
            try:
                pw = getpass.getpass("KeePassXC 主密码（不回显）: ")
            except (EOFError, KeyboardInterrupt):
                err("已取消")
                return 1
        r = call("/unlock", payload={"password": pw, "remember": remember}, timeout=60)
        out(json.dumps(r, ensure_ascii=False, indent=2))
        return 0

    if cmd == "forget":
        out(json.dumps(call("/forget", payload={}), ensure_ascii=False, indent=2))
        return 0

    if cmd == "totp":
        if not rest:
            err("用法: kp totp <条目> [--json]")
            return 1
        as_json = "--json" in rest
        entry = " ".join(a for a in rest if a != "--json")
        r = call("/totp?" + urllib.parse.urlencode({"entry": entry}), timeout=30)
        if as_json:
            out(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            out(f"{r.get('code')}  (剩余 {r.get('remaining')} 秒)")
        return 0

    if cmd == "http":
        # kp http <条目> <url> [--method M] [--data D | --data-base64 B]
        #         [--header 'K: V']... [--auth none|bearer|basic] [--json] [--timeout N]
        if len(rest) < 2:
            err("用法: kp http <条目> <url> [--method M] [--data D] [--header 'K: V'] [--auth bearer|basic|none] [--json]")
            return 1
        entry, url = rest[0], rest[1]
        payload: dict = {"entry": entry, "url": url, "method": "GET", "headers": {}, "auth": "none"}
        as_json = False
        i = 2
        while i < len(rest):
            a = rest[i]
            if a == "--json":
                as_json = True
                i += 1
                continue
            if a == "--method" and i + 1 < len(rest):
                payload["method"] = rest[i + 1]
                i += 2
                continue
            if a == "--data" and i + 1 < len(rest):
                payload["body"] = rest[i + 1]
                i += 2
                continue
            if a == "--data-base64" and i + 1 < len(rest):
                payload["body"] = rest[i + 1]
                payload["body_base64"] = True
                i += 2
                continue
            if a == "--auth" and i + 1 < len(rest):
                payload["auth"] = rest[i + 1]
                i += 2
                continue
            if a == "--follow":
                payload["follow_redirects"] = True
                i += 1
                continue
            if a == "--timeout" and i + 1 < len(rest):
                payload["timeout_sec"] = int(rest[i + 1])
                i += 2
                continue
            if a == "--header" and i + 1 < len(rest):
                kv = rest[i + 1]
                k, sep, v = kv.partition(":")
                if not sep:
                    err(f"--header 需要 'K: V' 形式: {kv}")
                    return 1
                payload["headers"][k.strip()] = v.strip()
                i += 2
                continue
            err(f"未知参数: {a}")
            return 1
        r = call("/http", payload=payload, timeout=int(payload.get("timeout_sec", 60)) + 15)
        if as_json:
            out(json.dumps(r, ensure_ascii=False, indent=2))
            return 0
        body = r.get("body")
        if body is not None:
            sys.stdout.buffer.write(body.encode("utf-8"))
            sys.stdout.buffer.flush()
            if not body.endswith("\n"):
                out("")
        st = int(r.get("status", 0))
        if st >= 400:
            err(f"HTTP {st}")
            return 1
        return 0

    if cmd == "audit":
        if not rest or rest[0] in ("tail", "--tail"):
            n = 20
            for a in rest[1:]:
                if a.isdigit():
                    n = int(a)
            r = call("/audit?" + urllib.parse.urlencode({"tail": n}), timeout=15)
            for it in r.get("items", []):
                out(json.dumps(it, ensure_ascii=False))
            return 0
        if rest[0] in ("verify", "check"):
            r = call("/audit/verify", payload={}, timeout=30)
            out(json.dumps(r, ensure_ascii=False, indent=2))
            return 0 if r.get("ok") else 1
        err("用法: kp audit [tail [N]] | kp audit verify")
        return 1

    if cmd == "autostart":
        return autostart(rest)

    if cmd in ("list", "search"):
        as_json = "--json" in rest
        rest = [a for a in rest if a != "--json"]
        if cmd == "search":
            if not rest:
                err("用法: kp search <关键词>")
                return 1
            q = " ".join(rest)
            r = call("/search?" + urllib.parse.urlencode({"q": q}))
        else:
            r = call("/list")
        if as_json:
            out(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            table(r.get("items", []))
            out()
            out(f"共 {r.get('count', 0)} 条")
        return 0

    if cmd == "attachments":
        if not rest:
            err("用法: kp attachments <条目>")
            return 1
        r = call("/attachments?entry=" + urllib.parse.quote(" ".join(rest)))
        for it in r.get("items", []):
            out(f"{it['name']}  ({it['bytes']} B)")
        out(f"共 {r.get('count', 0)} 个附件")
        return 0

    if cmd == "mkdir":
        if not rest:
            err("用法: kp mkdir <分组>")
            return 1
        out(json.dumps(call("/mkdir", payload={"group": " ".join(rest)}),
                       ensure_ascii=False, indent=2))
        return 0

    if cmd in ("add", "edit"):
        # 密码只从 stdin 读，绝不走命令行参数（避免进 shell 历史 / 进程表）
        opts = {}
        positional = []
        i = 0
        while i < len(rest):
            a = rest[i]
            if a in ("--username", "--url", "--notes", "--title",
                     "--password-stdin", "--ask-password"):
                if a == "--password-stdin":
                    opts["password"] = sys.stdin.readline().rstrip("\r\n")
                    i += 1
                    continue
                if a == "--ask-password":
                    opts["ask"] = True
                    i += 1
                    continue
                if i + 1 >= len(rest):
                    err(f"{a} 缺少值")
                    return 1
                opts[a.lstrip("-")] = rest[i + 1]
                i += 2
                continue
            positional.append(a)
            i += 1
        if cmd == "add":
            if not positional:
                err("用法: kp add <分组>/<标题> [--username U] [--url U] [--notes N] [--password-stdin]")
                return 1
            full = " ".join(positional)
            group, _, title = full.rpartition("/")
            opts.update({"group": group, "title": title or full})
            ask = opts.pop("ask", False)
            res = call("/add", payload=opts)
            out(json.dumps(res, ensure_ascii=False, indent=2))
            if ask:
                return ask_password(res["path"])
            return 0
        else:
            if not positional:
                err("用法: kp edit <条目> [--title T] [--username U] [--url U] [--notes N] [--password-stdin]")
                return 1
            opts["entry"] = " ".join(positional)
            ask = opts.pop("ask", False)
            out(json.dumps(call("/edit", payload=opts), ensure_ascii=False, indent=2))
            if ask:
                return ask_password(opts["entry"])
            return 0

    if cmd == "askpw":
        if not rest:
            err("用法: kp askpw <条目>")
            return 1
        return ask_password(" ".join(rest))

    if cmd == "attach":
        if len(rest) < 2:
            err("用法: kp attach <条目> <文件> [--name 附件名]")
            return 1
        payload = {"entry": rest[0], "path": rest[1]}
        if "--name" in rest:
            i = rest.index("--name")
            if i + 1 < len(rest):
                payload["name"] = rest[i + 1]
        out(json.dumps(call("/attach", payload=payload), ensure_ascii=False, indent=2))
        return 0

    if cmd == "index":
        r = call("/index", payload={})
        out(json.dumps(r, ensure_ascii=False, indent=2))
        return 0

    if cmd == "ssh-list":
        r = call("/ssh-list", timeout=30)
        if r.get("count"):
            for k in r["keys"]:
                out(k)
        else:
            out("（agent 里没有钥匙）")
        return 0

    if cmd == "ssh-clear":
        r = call("/ssh-clear", payload={}, timeout=30)
        out(json.dumps(r, ensure_ascii=False, indent=2))
        return 0

    if cmd == "ssh-load":
        att = None
        if "--attachment" in rest:
            i = rest.index("--attachment")
            if i + 1 >= len(rest):
                err("用法: kp ssh-load <条目> [--attachment <附件名>]")
                return 1
            att = rest[i + 1]
            rest = rest[:i] + rest[i + 2:]
        if not rest:
            err("用法: kp ssh-load <条目> [--attachment <附件名>]")
            return 1
        r = call("/ssh-load", payload={"entry": " ".join(rest), "attachment": att},
                 timeout=120)
        out(f"已载入：{r.get('attachment')}  （条目 {r.get('entry')}）")
        for k in r.get("added") or []:
            out("  " + k)
        out(f"agent 现有钥匙 {r.get('total')} 把；临时文件已删除: {r.get('tmp_removed')}")
        return 0

    if cmd == "ssh":
        # 直通 Windows 自带 ssh（只有它能用命名管道 agent；Git bash 那个不行）
        exe = (cfg().get("ssh") or {}).get("ssh") or "ssh"
        import subprocess
        args = rest[1:] if rest and rest[0] == "--" else rest
        return subprocess.call([exe, *args])

    if cmd == "exec":
        if "--" not in rest:
            err("用法: kp exec <条目> [--stdin-secret] -- <命令...>")
            return 1
        i = rest.index("--")
        head, tail = rest[:i], rest[i + 1:]
        use_stdin = "--stdin-secret" in head
        head = [a for a in head if a != "--stdin-secret"]
        if not head or not tail:
            err("用法: kp exec <条目> [--stdin-secret] -- <命令...>")
            return 1
        entry = " ".join(head)
        r = call("/exec", payload={"entry": entry, "argv": tail,
                                   "stdin_secret": use_stdin})
        if r.get("stdout"):
            sys.stdout.buffer.write(r["stdout"].encode("utf-8"))
            sys.stdout.buffer.flush()
        if r.get("stderr"):
            sys.stderr.buffer.write(r["stderr"].encode("utf-8"))
            sys.stderr.buffer.flush()
        return int(r.get("rc", 0))

    err(f"未知命令: {cmd}\n用 kp --help 看用法")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
