#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dsh-credential-bridge broker v2 regression tests (Windows integration suite).

全部用临时目录 + 临时 kdbx（临时主密码/条目密码），不碰真实保险箱、不碰生产端口/状态目录。
Set KP_KEEPASSXC_CLI to the keepassxc-cli executable, or put it on PATH:
    python tests/test_kp_v2.py -v
"""
from __future__ import annotations

import base64
import copy
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BROKER = ROOT / "broker" if (ROOT / "broker" / "kp-broker.py").is_file() else ROOT


def find_keepassxc_cli() -> Path | None:
    env = os.environ.get("KP_KEEPASSXC_CLI")
    candidates: list[Path] = []
    if env:
        candidates.append(Path(env))
    found = shutil.which("keepassxc-cli")
    if found:
        candidates.append(Path(found))
    if os.name == "nt":
        candidates += [
            Path(r"C:/Program Files/KeePassXC/keepassxc-cli.exe"),
            Path(r"C:/Program Files (x86)/KeePassXC/keepassxc-cli.exe"),
        ]
    else:
        candidates += [
            Path("/usr/bin/keepassxc-cli"),
            Path("/usr/local/bin/keepassxc-cli"),
            Path("/opt/homebrew/bin/keepassxc-cli"),
        ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


KPCLI = find_keepassxc_cli()
if str(BROKER) not in sys.path:
    sys.path.insert(0, str(BROKER))
MASTER = "kp-test-master-2026"
DEMO_PW = "s3cr3t-Pw-9xQ!"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/redir":
            target = urllib.parse.parse_qs(parsed.query).get("to", ["/api"])[0]
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        obj = {
            "path": self.path,
            "authorization": self.headers.get("Authorization", ""),
            "x_test": self.headers.get("X-Test", ""),
            "body": body.decode("utf-8", "replace"),
        }
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = _go
    do_POST = _go


class KpV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name != "nt":
            raise unittest.SkipTest("Windows only (DPAPI / keepassxc-cli.exe)")
        if KPCLI is None:
            raise unittest.SkipTest("keepassxc-cli not found: set KP_KEEPASSXC_CLI or add it to PATH")
        cls.tmp = Path(tempfile.mkdtemp(prefix="kp-v2-test-"))
        cls.state = cls.tmp / "state"
        cls.state.mkdir()
        cls.db = cls.tmp / "fixture.kdbx"
        cls.proc = None

        # 临时回显服务器（测试 /exec 与 /http 的认证/脱敏）
        cls.echo = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
        cls.echo_port = cls.echo.server_address[1]
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()

        # 用 keepassxc-cli 造一个带主密码的临时库
        def run_cli(args, stdin):
            p = subprocess.run([str(KPCLI), *args], input=stdin.encode("utf-8"), capture_output=True)
            if p.returncode != 0:
                raise RuntimeError(p.stderr.decode("utf-8", "replace") or p.stdout.decode("utf-8", "replace"))

        run_cli(["db-create", "-q", "-p", str(cls.db)], f"{MASTER}\n{MASTER}\n")
        run_cli(["add", "-q", "-p", "-u", "alice", "--url", f"http://127.0.0.1:{cls.echo_port}/", str(cls.db), "demo"],
                f"{MASTER}\n{DEMO_PW}\n{DEMO_PW}\n")
        run_cli(["add", "-q", "-p", "-u", "bob", "--url", "https://api.example.com/", str(cls.db), "other"],
                f"{MASTER}\nOtherPass!42\nOtherPass!42\n")

        cls.port = free_port()
        cls.cfg_path = cls.tmp / "config.json"
        cls.cfg = {
            "host": "127.0.0.1", "port": cls.port,
            "database": str(cls.db), "keepassxc_cli": str(KPCLI),
            "index_file": str(cls.tmp / "index.md"),
            "write": {"enabled": True},
            "exec": {
                "allowed_commands": ["curl", "mysql", "psql", "ssh"],
                "denied_flags": ["-v", "--trace", "--trace-ascii", "-K", "--config", "--libcurl", "-E", "--dump-header"],
                "denied_substrings": ["ProxyCommand"],
                "timeout_sec": 20,
            },
            "security": {"idle_lock_minutes": 0, "auto_unlock": True, "require_hello": False,
                         "unlock_max_attempts": 3, "unlock_lockout_sec": 2},
            "policy": {"host_enforcement": "enforce", "approve_unknown_hosts": False,
                       "approval_timeout_sec": 5, "entry_hosts": {}, "default_allow_hosts": []},
            "http": {"timeout_sec": 20, "max_response_bytes": 200_000},
        }
        cls.cfg_path.write_text(json.dumps(cls.cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        cls.env = os.environ.copy()
        cls.env["KP_STATE_DIR"] = str(cls.state)
        cls.env["PYTHONIOENCODING"] = "utf-8"
        cls.env["PYTHONUTF8"] = "1"
        cls.start_broker(with_password=True)

    @classmethod
    def start_broker(cls, with_password: bool):
        args = [sys.executable, str(BROKER / "kp-broker.py"), "--config", str(cls.cfg_path), "--port", str(cls.port)]
        cls.proc = subprocess.Popen(
            args + (["--password-stdin"] if with_password else []),
            stdin=subprocess.PIPE if with_password else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=cls.env, cwd=str(BROKER),
        )
        if with_password:
            cls.proc.stdin.write((MASTER + "\n").encode("utf-8"))
            cls.proc.stdin.flush()
            cls.proc.stdin.close()
        deadline = time.time() + 30
        while time.time() < deadline:
            if cls.proc.poll() is not None:
                raise RuntimeError("broker exited: " + cls.proc.stderr.read().decode("utf-8", "replace"))
            try:
                st, j = cls.call("/health")
                if st == 200 and j.get("ok"):
                    return
            except Exception:
                pass
            time.sleep(0.25)
        raise RuntimeError("broker did not become ready")

    @classmethod
    def tearDownClass(cls):
        try:
            if cls.proc and cls.proc.poll() is None:
                cls.proc.terminate()
                try:
                    cls.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    cls.proc.kill()
        finally:
            cls.echo.shutdown()
            cls.echo.server_close()
            shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def call(cls, path: str, payload: dict | None = None, timeout: float = 30):
        token = (cls.state / "token").read_text(encoding="utf-8").strip()
        headers = {"Authorization": "Bearer " + token}
        data = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        url = f"http://127.0.0.1:{cls.port}{path}"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if payload is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8"))
            except Exception:
                return e.code, {"error": "non-json"}

    def _load_module(self):
        old = os.environ.get("KP_STATE_DIR")
        os.environ["KP_STATE_DIR"] = str(self.state)
        try:
            spec = importlib.util.spec_from_file_location("kpb_test_mod", BROKER / "kp-broker.py")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
        finally:
            if old is None:
                os.environ.pop("KP_STATE_DIR", None)
            else:
                os.environ["KP_STATE_DIR"] = old

    # ---------------------------------------------------------------- cases
    def test_01_health(self):
        st, j = self.call("/health")
        self.assertEqual(st, 200)
        self.assertEqual(j["version"], "2.0")
        self.assertFalse(j["locked"])
        self.assertEqual(j["entries"], 2)
        self.assertFalse(j["remembered"])
        self.assertEqual(j["unlock"], "master-password(memory)")
        self.assertIsNotNone(j.get("unlocked_at"))
        self.assertIn("last_activity_sec", j)

    def test_02_list_no_secrets(self):
        st, j = self.call("/list")
        self.assertEqual(st, 200)
        self.assertEqual(j["count"], 2)
        text = json.dumps(j, ensure_ascii=False)
        self.assertNotIn(DEMO_PW, text)
        self.assertNotIn("OtherPass!42", text)
        for it in j["items"]:
            self.assertNotIn("notes", it)
            self.assertIn("has_totp", it)
            self.assertIn("allowed_hosts", it)
            self.assertIn("last_used", it)
            self.assertIn("use_count", it)
        demo = next(it for it in j["items"] if it["title"] == "demo")
        self.assertIn("127.0.0.1", demo["allowed_hosts"])
        # The legacy ?notes=1 query is ignored: notes are never API metadata.
        st, j = self.call("/list?notes=1")
        self.assertEqual(st, 200)
        self.assertNotIn("notes", json.dumps(j, ensure_ascii=False))
        st, j = self.call("/search?q=demo")
        self.assertEqual([it["title"] for it in j["items"]], ["demo"])

    def test_03_exec_redaction_and_host(self):
        url = f"http://127.0.0.1:{self.echo_port}/echo?x={{secret}}&m=--max-time"
        st, j = self.call("/exec", {"entry": "demo", "argv": ["curl", "-s", "--max-time", "10", url]})
        self.assertEqual(st, 200, j)
        self.assertEqual(j["rc"], 0, j)
        self.assertNotIn(DEMO_PW, j["stdout"])
        self.assertIn("«REDACTED»", j["stdout"])

        # curl -u alice:<pw>：回显的是 Base64(alice:<pw>)，也必须被脱敏
        st, j = self.call("/exec", {"entry": "demo", "argv": [
            "curl", "-s", "--max-time", "10", "-u", "alice:{secret}", f"http://127.0.0.1:{self.echo_port}/basic"]})
        self.assertEqual(st, 200, j)
        basic = base64.b64encode(f"alice:{DEMO_PW}".encode()).decode()
        self.assertNotIn(basic, j["stdout"])
        self.assertIn("Basic «REDACTED»", j["stdout"])

        # host_enforcement=enforce：条目 URL 只允许 127.0.0.1；localhost 不在白名单 → 403 且未执行
        st, j = self.call("/exec", {"entry": "demo", "argv": [
            "curl", "-s", "--max-time", "5", f"http://localhost:{self.echo_port}/x?x={{secret}}"]})
        self.assertEqual(st, 403, j)
        self.assertIn("不允许访问主机", j["error"])

        # 原白名单/黑名单仍然生效
        st, j = self.call("/exec", {"entry": "demo", "argv": ["curl", "-v", "http://127.0.0.1/"]})
        self.assertEqual(st, 403)
        st, j = self.call("/exec", {"entry": "demo", "argv": ["python", "-c", "print({secret})"]})
        self.assertEqual(st, 403)

        # argv[0] is a command KEY, not a path: executable paths are rejected.
        for bad_arg0 in ("C:/Windows/System32/curl.exe", "/tmp/curl", "..\\curl.exe", "c:curl"):
            st, j = self.call("/exec", {"entry": "demo", "argv": [bad_arg0, f"http://127.0.0.1:{self.echo_port}/x"]})
            self.assertEqual(st, 403, (bad_arg0, j))
            self.assertIn("argv[0]", j["error"])

        # Scheme-less curl URLs must still be checked against the host policy.
        st, j = self.call("/exec", {"entry": "demo", "argv": [
            "curl", "-s", "-H", "Authorization: Bearer {secret}", f"localhost:{self.echo_port}/evil"]})
        self.assertEqual(st, 403, j)
        self.assertIn("不允许访问主机", j["error"])

        # Scheme-less URLs still work when the host is allowed.
        st, j = self.call("/exec", {"entry": "demo", "argv": [
            "curl", "-s", "--max-time", "10", f"127.0.0.1:{self.echo_port}/echo?x={{secret}}"]})
        self.assertEqual(st, 200, j)
        self.assertNotIn(DEMO_PW, j["stdout"])
        self.assertIn("«REDACTED»", j["stdout"])

        # Proxy/redirect/destination-rewrite options are denied by baseline
        # (independent of config.exec.denied_flags).
        for argv in (
            ["curl", "-s", "--proxy", "http://localhost:8080", "http://127.0.0.1/x"],
            ["curl", "-s", "-x", "localhost:8080", "http://127.0.0.1/x"],
            ["curl", "-sL", "http://127.0.0.1/x"],
            ["curl", "-s", "--location-trusted", "http://127.0.0.1/x"],
            ["curl", "-s", "--connect-to", "127.0.0.1:1:localhost:2", "http://127.0.0.1/x"],
            ["curl", "-s", "--resolve", "127.0.0.1:80:1.2.3.4", "http://127.0.0.1/x"],
        ):
            st, j = self.call("/exec", {"entry": "demo", "argv": argv})
            self.assertEqual(st, 403, (argv, j))

        # curl with no determinable target is refused (fail closed).
        st, j = self.call("/exec", {"entry": "demo", "argv": ["curl", "--version"]})
        self.assertEqual(st, 403, j)

        # DB clients: defaults/DSN hosts are checked too (enforce blocks localhost).
        st, j = self.call("/exec", {"entry": "demo", "argv": ["mysql", "-u", "root", "-e", "select 1"]})
        self.assertEqual(st, 403, j)
        self.assertIn("不允许访问主机", j["error"])
        st, j = self.call("/exec", {"entry": "demo", "argv": ["psql", "postgresql://u:p@localhost/db", "-c", "select 1"]})
        self.assertEqual(st, 403, j)
        self.assertIn("不允许访问主机", j["error"])
        # ssh jump options are denied even though ssh is on the allowlist.
        st, j = self.call("/exec", {"entry": "demo", "argv": ["ssh", "-J", "jump.example", "127.0.0.1"]})
        self.assertEqual(st, 403, j)

    def test_04_http_capability(self):
        base = f"http://127.0.0.1:{self.echo_port}"
        st, j = self.call("/http", {"entry": "demo", "url": base + "/api", "method": "GET", "auth": "bearer"})
        self.assertEqual(st, 200, j)
        self.assertEqual(j["status"], 200)
        inner = json.loads(j["body"])
        self.assertEqual(inner["authorization"], "Bearer «REDACTED»")
        self.assertNotIn(DEMO_PW, j["body"])

        st, j = self.call("/http", {"entry": "demo", "url": base + "/api", "auth": "basic"})
        inner = json.loads(j["body"])
        self.assertEqual(inner["authorization"], "Basic «REDACTED»")
        self.assertNotIn(base64.b64encode(f"alice:{DEMO_PW}".encode()).decode(), j["body"])

        st, j = self.call("/http", {"entry": "demo", "url": base + "/api", "method": "POST",
                                    "headers": {"X-Test": "{secret}"}, "body": "token={secret}"})
        inner = json.loads(j["body"])
        self.assertEqual(inner["x_test"], "«REDACTED»")
        self.assertEqual(inner["body"], "token=«REDACTED»")
        self.assertNotIn(DEMO_PW, j["body"])

        # 未知 host → 403（host_enforcement=enforce）
        st, j = self.call("/http", {"entry": "demo", "url": f"http://localhost:{self.echo_port}/x", "auth": "bearer"})
        self.assertEqual(st, 403, j)
        self.assertIn("不允许访问主机", j["error"])

        st, j = self.call("/http", {"entry": "demo", "url": "ftp://example.com/x"})
        self.assertEqual(st, 400)

        # Redirects stay on the authorised host. Same-host relative redirect
        # works with secret headers redacted; cross-host redirect is refused.
        base_no_slash = f"http://127.0.0.1:{self.echo_port}"
        st, j = self.call("/http", {"entry": "demo", "url": base_no_slash + "/redir?to=/api",
                                    "auth": "bearer", "follow_redirects": True})
        self.assertEqual(st, 200, j)
        inner = json.loads(j["body"])
        self.assertEqual(inner["path"], "/api")
        self.assertEqual(inner["authorization"], "Bearer «REDACTED»")
        self.assertNotIn(DEMO_PW, j["body"])
        st, j = self.call("/http", {"entry": "demo", "url": base_no_slash + "/redir?to=" + urllib.parse.quote(
                                        f"http://localhost:{self.echo_port}/api"),
                                    "auth": "bearer", "follow_redirects": True})
        self.assertEqual(st, 502, j)
        self.assertIn("跨主机重定向被拒绝", j["error"])
        # Default still does not follow redirects at all.
        st, j = self.call("/http", {"entry": "demo", "url": base_no_slash + "/redir?to=/api", "auth": "bearer"})
        self.assertEqual(st, 200, j)
        self.assertEqual(j["status"], 302)

    def test_05_totp_missing_is_clean_error(self):
        st, j = self.call("/totp?entry=demo")
        self.assertEqual(st, 404, j)
        self.assertIn("TOTP", j["error"])
        st, j = self.call("/totp?entry=nonexistent-entry")
        self.assertEqual(st, 404)

    def test_06_cli(self):
        env = self.env.copy()
        env["KP_PORT"] = str(self.port)
        base = [sys.executable, str(BROKER / "kp.py")]

        p = subprocess.run(base + ["status"], env=env, capture_output=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        self.assertIn("2.0", p.stdout.decode("utf-8", "replace"))

        p = subprocess.run(base + ["http", "demo", f"http://127.0.0.1:{self.echo_port}/cli", "--auth", "bearer", "--json"],
                           env=env, capture_output=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        j = json.loads(p.stdout.decode("utf-8"))
        self.assertEqual(j["status"], 200)
        self.assertEqual(json.loads(j["body"])["authorization"], "Bearer «REDACTED»")

    def test_07_audit_chain(self):
        st, j = self.call("/audit/verify", {})
        self.assertEqual(st, 200, j)
        self.assertTrue(j["ok"], j)
        lines = [ln for ln in (self.state / "audit.log").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(j["lines"], 8)
        text = "\n".join(lines)
        self.assertNotIn(DEMO_PW, text)
        self.assertNotIn(base64.b64encode(f"alice:{DEMO_PW}".encode()).decode(), text)
        rec = json.loads(lines[-1])
        self.assertIn("seq", rec)
        self.assertIn("hash", rec)

        # 篡改一行（改状态码）→ 校验必须失败并指出行号
        tampered = self.tmp / "tampered.log"
        victim = None
        for i, ln in enumerate(lines):
            r = json.loads(ln)
            if r.get("action") == "http" and r.get("status") == 200:
                r["status"] = 418
                lines[i] = json.dumps(r, ensure_ascii=False)
                victim = i + 1
                break
        self.assertIsNotNone(victim)
        tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")
        mod = self._load_module()
        res = mod.verify_audit(tampered)
        self.assertFalse(res["ok"], res)
        self.assertEqual(res["first_bad"], victim)

    def test_08_policy_approval_and_idle_lock_unit(self):
        mod = self._load_module()
        cfg = copy.deepcopy(self.cfg)
        cfg["policy"]["approve_unknown_hosts"] = True
        cfg["policy"]["host_enforcement"] = "enforce"
        cfg["security"]["idle_lock_minutes"] = 0.05
        vault = mod.Vault(cfg, [], MASTER)          # 主密码直接传入 → 初始即解锁
        self.assertFalse(vault.is_locked())
        calls = []

        def fake(entry, action, host, detail, timeout):
            calls.append((entry, host, action))
            return "once" if host == "once.example" else ("until_lock" if host == "locked.example" else "deny")

        b = mod.Broker(cfg, vault, "tok", approver=fake)
        # 已有 URL 的主机：直接放行，不弹卡
        ok, why = b.authorize_host("demo", "127.0.0.1", "http", "")
        self.assertTrue(ok)
        self.assertEqual(calls, [])
        # 未知主机：允许一次（不缓存）
        ok, _ = b.authorize_host("demo", "once.example", "http", "GET x")
        self.assertTrue(ok)
        ok, _ = b.authorize_host("demo", "once.example", "http", "GET x")
        self.assertTrue(ok)
        self.assertEqual([c[1] for c in calls], ["once.example", "once.example"])
        # until_lock：只问一次，之后走 grants
        ok, _ = b.authorize_host("demo", "locked.example", "http", "GET x")
        self.assertTrue(ok)
        ok, _ = b.authorize_host("demo", "locked.example", "http", "GET x")
        self.assertTrue(ok)
        self.assertEqual([c[1] for c in calls].count("locked.example"), 1)
        # 拒绝
        ok, why = b.authorize_host("demo", "evil.example", "http", "GET x")
        self.assertFalse(ok)
        self.assertIn("拒绝", why)

        # 空闲自动锁定：0.05 分钟 = 3 秒
        b.touch()
        self.assertFalse(b.auto_lock_if_idle(now=b.last_activity + 1.0))
        self.assertTrue(b.auto_lock_if_idle(now=b.last_activity + 3.5))
        self.assertTrue(vault.is_locked())
        self.assertFalse(b.auto_lock_if_idle(now=b.last_activity + 100))

    def test_08b_approval_via_dsh_queue(self):
        mod = self._load_module()
        cfg = copy.deepcopy(self.cfg)
        cfg["policy"].update({"approve_unknown_hosts": True, "approval_mode": "dsh", "approval_timeout_sec": 1})
        vault = mod.Vault(cfg, [], MASTER)
        b = mod.Broker(cfg, vault, "tok")

        def wait_pending():
            deadline = time.time() + 3
            while time.time() < deadline:
                items = b.list_approvals()
                if items:
                    return items
                time.sleep(0.02)
            return []

        # until_lock：DSH 端决定一次，之后该 host 走 grants 不再问
        result = {}
        t = threading.Thread(target=lambda: result.setdefault("r", b.authorize_host("demo", "novel.example", "http", "GET x")))
        t.start()
        pend = wait_pending()
        self.assertEqual(len(pend), 1, pend)
        self.assertEqual(pend[0]["entry"], "demo")
        self.assertEqual(pend[0]["host"], "novel.example")
        self.assertNotIn("event", pend[0])
        self.assertTrue(b.decide_approval(pend[0]["id"], "until_lock"))
        self.assertFalse(b.decide_approval(pend[0]["id"], "once"))   # 已经决定过
        t.join(3)
        ok, why = result["r"]
        self.assertTrue(ok, why)
        self.assertIn(("demo", "novel.example", "http"), b.grants)
        self.assertTrue(b.authorize_host("demo", "novel.example", "http", "")[0])   # 不再排队

        # once：允许这次，但不缓存
        result = {}
        t = threading.Thread(target=lambda: result.setdefault("r", b.authorize_host("demo", "once.example", "http", "GET y")))
        t.start()
        pend = wait_pending()
        self.assertEqual(len(pend), 1)
        self.assertTrue(b.decide_approval(pend[0]["id"], "once"))
        t.join(3)
        self.assertTrue(result["r"][0])
        self.assertNotIn(("demo", "once.example", "http"), b.grants)

        # deny
        result = {}
        t = threading.Thread(target=lambda: result.setdefault("r", b.authorize_host("demo", "deny.example", "http", "GET z")))
        t.start()
        pend = wait_pending()
        self.assertTrue(b.decide_approval(pend[0]["id"], "deny"))
        t.join(3)
        self.assertFalse(result["r"][0])

        # 非法 choice
        self.assertFalse(b.decide_approval("nope", "whatever"))

        # 无人审批 → 到点自动拒绝（approval_timeout_sec=1）
        ok, why = b.authorize_host("demo", "slow.example", "http", "GET slow")
        self.assertFalse(ok)
        self.assertIn("拒绝", why)
        self.assertEqual(b.list_approvals(), [])

        # 审批中锁定 → 立即拒绝在等的那一个
        result = {}
        t = threading.Thread(target=lambda: result.setdefault("r", b.authorize_host("demo", "lockedlock.example", "http", "GET q")))
        t.start()
        pend = wait_pending()
        self.assertEqual(len(pend), 1)
        b.vault.lock()
        b.deny_all_approvals()
        t.join(3)
        self.assertFalse(result["r"][0])
        self.assertEqual(b.list_approvals(), [])

        # 已决历史（最新在前）覆盖 once / until_lock / deny / timeout / 锁定取消
        hist = b.list_approval_history()
        decisions = {h["decision"] for h in hist}
        self.assertTrue({"once", "until_lock", "deny", "timeout"}.issubset(decisions), decisions)
        self.assertTrue(all("event" not in h for h in hist))

        # 「锁定前一直允许」授权可列出、可撤销
        self.assertIn({"entry": "demo", "host": "novel.example", "action": "http"}, b.list_grants())
        self.assertEqual(b.revoke_grants("demo", "novel.example"), 1)
        self.assertFalse(any(g["host"] == "novel.example" for g in b.list_grants()))

    def test_08c_reload_config_unit(self):
        mod = self._load_module()
        alt_cfg = self.tmp / "alt-config.json"
        data = copy.deepcopy(self.cfg)
        alt_cfg.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        cfg2 = copy.deepcopy(data)
        cfg2["_config_path"] = str(alt_cfg)
        vault = mod.Vault(cfg2, [], MASTER)
        self.assertFalse(vault.is_locked())
        b = mod.Broker(cfg2, vault, "tok")
        orig_db = b.vault.db

        # 1) 热字段：策略 / 空闲锁 —— 同一个库不丢解锁状态
        data["policy"]["host_enforcement"] = "enforce"
        data["security"]["idle_lock_minutes"] = 33
        alt_cfg.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        res = b.reload_config()
        self.assertFalse(res["vaultChanged"])
        self.assertEqual(b.cfg["policy"]["host_enforcement"], "enforce")
        self.assertEqual(b.cfg["security"]["idle_lock_minutes"], 33)
        self.assertEqual(b.vault.db, orig_db)
        self.assertFalse(b.vault.is_locked())

        # 2) 库里路径不存在 → 报错且旧配置/旧库保持不变
        data["database"] = str(self.tmp / "no-such-vault.kdbx")
        alt_cfg.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        with self.assertRaises(ValueError):
            b.reload_config()
        self.assertEqual(b.cfg["database"], orig_db)
        self.assertEqual(b.vault.db, orig_db)

        # 3) 换到另一个合法 kdbx → 重建 Vault 并锁定，需新库主密码解锁
        second = self.tmp / "second.kdbx"
        shutil.copyfile(self.db, second)
        data["database"] = str(second)
        alt_cfg.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        res = b.reload_config()
        self.assertTrue(res["vaultChanged"])
        self.assertTrue(res["locked"])
        self.assertTrue(b.vault.is_locked())
        self.assertEqual(os.path.normcase(b.vault.db), os.path.normcase(str(second)))
        with self.assertRaises(mod.VaultLocked):
            b.vault.listing(ttl=0)
        b.vault.do_unlock(MASTER, force_verify=True)      # 副本同主密码，可解锁
        self.assertEqual(len(b.vault.listing(ttl=0)), 2)

    def test_08d_parse_export_totp_metadata_and_policy_update_unit(self):
        mod = self._load_module()

        # export XML: only "has_totp" flag; neither password nor TOTP seed leaks.
        xml = (
            "<KeePassFile><Root><Group><Name>Root</Name><Entry>"
            "<String><Key>Title</Key><Value>otp-entry</Value></String>"
            "<String><Key>UserName</Key><Value>u</Value></String>"
            "<String><Key>Password</Key><Value>LEAK-PASSWORD</Value></String>"
            "<String><Key>otp</Key><Value>otpauth://totp/Example:u?secret=LEAK-SEED</Value></String>"
            "</Entry></Group></Root></KeePassFile>"
        )
        items = mod.parse_export_xml(xml)
        self.assertEqual(len(items), 1)
        self.assertTrue(items[0]["has_totp"])
        dumped = json.dumps(items, ensure_ascii=False)
        self.assertNotIn("LEAK-PASSWORD", dumped)
        self.assertNotIn("LEAK-SEED", dumped)
        self.assertNotIn("Password", dumped)

        # policy update: whitelist only, atomic write + backup, reload, validation.
        alt_cfg = self.tmp / "policy-config.json"
        data = copy.deepcopy(self.cfg)
        alt_cfg.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        cfg = copy.deepcopy(data)
        cfg["_config_path"] = str(alt_cfg)
        vault = mod.Vault(cfg, [], MASTER)
        b = mod.Broker(cfg, vault, "tok")
        res = b.update_settings({
            "host_enforcement": "enforce",
            "approve_unknown_hosts": True,
            "approval_mode": "dsh",
            "idle_lock_minutes": 30,
            "entry_hosts": {"demo": ["API.Example.com", "127.0.0.1", "api.example.com"]},
            "lock_on_lock_screen": True,
            "lock_on_resume": True,
        })
        self.assertTrue(res["ok"])
        self.assertEqual(res["policy"]["host_enforcement"], "enforce")
        self.assertEqual(res["policy"]["entry_hosts"], {"demo": ["api.example.com", "127.0.0.1"]})
        self.assertEqual(res["security"]["idle_lock_minutes"], 30)
        self.assertTrue(res["security"]["lock_on_lock_screen"])
        self.assertFalse(vault.is_locked())
        raw = json.loads(alt_cfg.read_text(encoding="utf-8"))
        self.assertEqual(raw["database"], str(self.db))          # vault path untouched
        self.assertEqual(raw["policy"]["approval_mode"], "dsh")
        self.assertTrue((alt_cfg.parent / (alt_cfg.name + ".bak")).exists())

        for bad in (
            {"host_enforcement": "strict"},
            {"entry_hosts": {"demo": ["https://api.example.com/x"]}},
            {"entry_hosts": {"demo": "not-a-list"}},
            {"idle_lock_minutes": 1441},
            {"approve_unknown_hosts": "yes"},
            {"unknown_field": 1},
        ):
            with self.assertRaises(ValueError, msg=str(bad)):
                b.update_settings(bad)
        # failed updates leave file and live policy unchanged
        self.assertEqual(json.loads(alt_cfg.read_text(encoding="utf-8"))["policy"]["host_enforcement"], "enforce")
        self.assertEqual(b.cfg["policy"]["host_enforcement"], "enforce")

    def test_08e_session_guards_unit(self):
        mod = self._load_module()
        cfg = copy.deepcopy(self.cfg)
        cfg["security"].update({"lock_on_resume": True, "lock_on_lock_screen": False})
        vault = mod.Vault(cfg, [], MASTER)
        b = mod.Broker(cfg, vault, "tok")
        self.assertFalse(b.check_session_guards(now_wall=1000.0, now_mono=10.0))
        self.assertFalse(vault.is_locked())
        # 90 s wall clock elapsed while monotonic only moved 5 s → sleep detected.
        self.assertTrue(b.check_session_guards(now_wall=1095.0, now_mono=15.0))
        self.assertTrue(vault.is_locked())

        cfg2 = copy.deepcopy(cfg)
        cfg2["security"].update({"lock_on_resume": False, "lock_on_lock_screen": True})
        vault2 = mod.Vault(cfg2, [], MASTER)
        b2 = mod.Broker(cfg2, vault2, "tok")
        original = mod.windows_desktop_locked
        try:
            mod.windows_desktop_locked = lambda: False
            self.assertFalse(b2.check_session_guards(now_wall=1000.0, now_mono=10.0))
            self.assertFalse(vault2.is_locked())
            mod.windows_desktop_locked = lambda: True
            self.assertTrue(b2.check_session_guards(now_wall=1005.0, now_mono=15.0))
            self.assertTrue(vault2.is_locked())
        finally:
            mod.windows_desktop_locked = original

    def test_08f_security_hardening_unit(self):
        mod = self._load_module()

        # --database override survives policy save/reload; vault stays unlocked.
        alt_cfg = self.tmp / "override-config.json"
        data = copy.deepcopy(self.cfg)
        data["database"] = str(self.tmp / "wrong-db-in-config.kdbx")  # deliberately missing
        alt_cfg.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        cfg = copy.deepcopy(data)
        cfg["_config_path"] = str(alt_cfg)
        cfg["database"] = str(self.db)
        cfg["_database_override"] = str(self.db)
        vault = mod.Vault(cfg, [], MASTER)
        b = mod.Broker(cfg, vault, "tok")
        res = b.update_settings({"idle_lock_minutes": 31})
        self.assertTrue(res["ok"])
        self.assertFalse(res["vaultChanged"])
        self.assertFalse(vault.is_locked())
        self.assertEqual(b.vault.db, str(self.db))
        self.assertEqual(b.cfg["database"], str(self.db))
        self.assertEqual(b.cfg["_database_override"], str(self.db))
        b.update_settings({"idle_lock_minutes": 30})
        self.assertFalse(b.vault.is_locked())
        self.assertEqual(b.vault.db, str(self.db))

        # command names only; destinations are parsed strictly.
        self.assertIsNone(mod.validate_argv(self.cfg, ["curl", "http://127.0.0.1/"]))
        self.assertIsNotNone(mod.validate_argv(self.cfg, ["/tmp/curl", "http://127.0.0.1/"]))
        self.assertIsNotNone(mod.validate_argv(self.cfg, ["curl", "-sL", "http://127.0.0.1/"]))
        self.assertIsNotNone(mod.validate_argv(self.cfg, ["curl", "--proxy=http://x", "http://127.0.0.1/"]))
        self.assertIsNotNone(mod.validate_argv(self.cfg, ["ssh", "-J", "jump.example", "host"]))
        self.assertIsNotNone(mod.validate_argv(self.cfg, ["ssh", "-F", "evil.conf", "host"]))
        self.assertIsNotNone(mod.validate_argv(self.cfg, ["mysql", "--defaults-file=evil.cnf", "-e", "select 1"]))
        self.assertIsNotNone(mod.validate_argv(self.cfg, ["psql", "--service=evil", "-c", "select 1"]))

        hosts, err = mod.extract_destinations_strict(
            ["curl", "-s", "-H", "X: http://not-a-target.example/", "example.com:8443/x"])
        self.assertIsNone(err)
        self.assertEqual(hosts, ["example.com"])
        hosts, err = mod.extract_destinations_strict(["curl", "-s", "--url", "HTTPS://API.Example.com/x"])
        self.assertIsNone(err)
        self.assertEqual(hosts, ["api.example.com"])
        hosts, err = mod.extract_destinations_strict(
            ["curl", "--data", "http://evil.example/x", "http://allowed.example/a", "scheme-less.example/b"])
        self.assertIsNone(err)
        self.assertEqual(hosts, ["allowed.example", "scheme-less.example"])
        _, err = mod.extract_destinations_strict(["curl", "https://*.example.com/x"])
        self.assertIsNotNone(err)
        self.assertEqual(mod.extract_destinations_strict(["mysql", "-u", "root"])[0], ["localhost"])
        self.assertEqual(mod.extract_destinations_strict(["psql", "postgresql://u:p@db.example/x"])[0], ["db.example"])
        self.assertEqual(mod.extract_destinations_strict(["psql", "-d", "host=db2.example dbname=x"])[0], ["db2.example"])
        self.assertEqual(mod.extract_destinations_strict(["sqlcmd", "-S", "tcp:db3.example,1433"])[0], ["db3.example"])
        self.assertEqual(mod.extract_destinations_strict(["ssh", "alice@ssh.example"])[0], ["ssh.example"])

        # usage_index only counts real credential uses.
        audit_file = self.tmp / "usage-audit.log"
        lines = [
            {"action": "approve", "entry": "demo", "choice": "deny", "ts": "2026-01-01T00:00:00+0800"},
            {"action": "http", "entry": "demo", "status": 200, "ts": "2026-01-01T00:00:01+0800"},
            {"action": "exec", "entry": "demo", "rc": 0, "ts": "2026-01-01T00:00:02+0800"},
            {"action": "totp", "entry": "demo", "ts": "2026-01-01T00:00:03+0800"},
            {"action": "grants-revoke", "entry": "demo", "ts": "2026-01-01T00:00:04+0800"},
            {"action": "exec", "entry": "demo", "blocked": "x", "ts": "2026-01-01T00:00:05+0800"},
            {"action": "unlock", "ok": True, "ts": "2026-01-01T00:00:06+0800"},
        ]
        audit_file.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
        old_audit = mod.AUDIT_FILE
        mod.AUDIT_FILE = audit_file
        try:
            idx = b.usage_index()
        finally:
            mod.AUDIT_FILE = old_audit
        self.assertEqual(idx["entries"]["demo"]["count"], 2)
        self.assertEqual(idx["entries"]["demo"]["last_used"], "2026-01-01T00:00:02+0800")
        self.assertEqual(idx["last_unlock"], "2026-01-01T00:00:06+0800")

        # If the vault becomes locked while an approval resolves as until_lock,
        # the request is denied and no grant survives into the next unlock.
        cfg2 = copy.deepcopy(self.cfg)
        cfg2["policy"].update({"approve_unknown_hosts": True, "host_enforcement": "enforce",
                               "approval_mode": "tk", "approval_timeout_sec": 2})
        vault2 = mod.Vault(cfg2, [], MASTER)

        def approver_locks(**_kw):
            vault2.lock()
            return "until_lock"

        b2 = mod.Broker(cfg2, vault2, "tok", approver=approver_locks)
        ok, why = b2.authorize_host("demo", "race.example", "http", "GET")
        self.assertFalse(ok)
        self.assertIn("锁定", why)
        self.assertEqual(b2.list_grants(), [])

    def test_09_lock_unlock_dpapi_autostart_and_lockout(self):
        # 锁定后：AI 的读写端点 423，health 显示 locked
        st, j = self.call("/lock", {})
        self.assertEqual(st, 200)
        self.assertTrue(j["locked"])
        st, j = self.call("/health")
        self.assertTrue(j["locked"])
        self.assertIsNone(j["entries"])
        for path, payload in (("/list", None), ("/search?q=demo", None), ("/exec", {"entry": "demo", "argv": ["curl", "http://127.0.0.1/"]}),
                              ("/http", {"entry": "demo", "url": f"http://127.0.0.1:{self.echo_port}/x"}),
                              ("/totp?entry=demo", None), ("/add", {"title": "x"})):
            st, j = self.call(path, payload)
            self.assertEqual(st, 423, (path, j))

        # 错误主密码 → 401，不泄露细节
        st, j = self.call("/unlock", {"password": "definitely-wrong"})
        self.assertEqual(st, 401)
        self.assertEqual(j["error"], "主密码错误或凭证库无法解锁")
        self.assertFalse((self.state / "master.dpapi").exists())

        # 正确主密码解锁
        st, j = self.call("/unlock", {"password": MASTER})
        self.assertEqual(st, 200, j)
        self.assertFalse(j["locked"])
        st, j = self.call("/list")
        self.assertEqual(st, 200)
        self.assertEqual(j["count"], 2)

        # 带 remember 解锁 → 写 DPAPI 文件（且不是明文）
        st, j = self.call("/unlock", {"password": MASTER, "remember": True})
        self.assertEqual(st, 200, j)
        self.assertTrue(j["remembered"])
        blob = (self.state / "master.dpapi").read_bytes()
        self.assertNotIn(MASTER.encode("utf-8"), blob)

        # 重启 broker（不给主密码）→ 自动用 DPAPI 解锁成功
        self.proc.terminate()
        self.proc.wait(timeout=8)
        self.start_broker(with_password=False)
        st, j = self.call("/health")
        self.assertEqual(st, 200)
        self.assertTrue(j["ok"])
        self.assertFalse(j["locked"])
        self.assertTrue(j["remembered"])
        st, j = self.call("/list")
        self.assertEqual(st, 200)
        self.assertEqual(j["count"], 2)

        # 忘记记住的主密码 → 文件删除
        st, j = self.call("/forget", {})
        self.assertEqual(st, 200)
        self.assertFalse((self.state / "master.dpapi").exists())

        # 失败次数锁定：max=3 → 第 4 次 429
        st, j = self.call("/lock", {})
        self.assertTrue(j["locked"])
        for _ in range(3):
            st, j = self.call("/unlock", {"password": "wrong"})
            self.assertEqual(st, 401)
        st, j = self.call("/unlock", {"password": MASTER})
        self.assertEqual(st, 429, j)
        self.assertIn("尝试过多", j["error"])

        # DPAPI 绑定库路径：错熵解不开（同一用户也不能拿另一个库的密文用）
        mod = self._load_module()
        import kp_win
        b = kp_win.protect("abc", mod._dpapi_entropy("C:/x/one.kdbx"))
        with self.assertRaises(Exception):
            kp_win.unprotect(b, mod._dpapi_entropy("C:/x/two.kdbx"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
