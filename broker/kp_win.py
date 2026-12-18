#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kp_win.py —— Windows 本机保护原语（只依赖标准库）

- DPAPI（CryptProtectData / CryptUnprotectData）：把主密码加密存盘，
  只有同一个 Windows 用户能解；配合 entropy 绑定到具体 kdbx 路径。
  这是「便利性」选项：挡别的账户 / 离线拷盘，挡不住你已登录会话里的同用户进程。
- Windows Hello（UserConsentVerifier，WinRT）：可选的在场确认。通过本目录的
  kp-hello.ps1 调 PowerShell；本机没设置 PIN/生物识别时返回不可用。

非 Windows 上 protect/unprotect 直接抛 RuntimeError；hello_* 返回不可用/False。
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_HELLO_PS1 = HERE / "kp-hello.ps1"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def _take(blob: "_DATA_BLOB") -> bytes:
    try:
        return ctypes.string_at(blob.pbData, blob.cbData)
    finally:
        if blob.pbData:
            ctypes.windll.kernel32.LocalFree(blob.pbData)


def available() -> bool:
    return os.name == "nt"


def protect(text: str, entropy: bytes = b"") -> bytes:
    """DPAPI 加密（当前 Windows 用户作用域）；返回二进制 blob。"""
    if os.name != "nt":
        raise RuntimeError("DPAPI 仅 Windows 可用")
    crypt32 = ctypes.windll.crypt32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int
    data = text.encode("utf-8")
    inb, _keep1 = _blob(data)
    ent = None
    _keep2 = None
    if entropy:
        ent, _keep2 = _blob(entropy)
    outb = _DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(inb), "kp-broker master password",
        ctypes.byref(ent) if ent is not None else None,
        None, None, 0, ctypes.byref(outb),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    return _take(outb)


def unprotect(blob: bytes, entropy: bytes = b"") -> str:
    """DPAPI 解密；任何失败都抛异常（调用方决定要不要降级为锁定）。"""
    if os.name != "nt":
        raise RuntimeError("DPAPI 仅 Windows 可用")
    crypt32 = ctypes.windll.crypt32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int
    inb, _keep1 = _blob(blob)
    ent = None
    _keep2 = None
    if entropy:
        ent, _keep2 = _blob(entropy)
    outb = _DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(inb), None,
        ctypes.byref(ent) if ent is not None else None,
        None, None, 0, ctypes.byref(outb),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return _take(outb).decode("utf-8")
    finally:
        pass


def _run_hello_ps(args: list[str], timeout: int = 40) -> str:
    if os.name != "nt" or not _HELLO_PS1.is_file():
        return "Unavailable"
    try:
        p = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", str(_HELLO_PS1), *args],
            capture_output=True, timeout=timeout, creationflags=_NO_WINDOW,
        )
        return p.stdout.decode("utf-8", "replace").strip()
    except Exception:
        return "Unavailable"


def hello_available() -> bool:
    """当前机器/当前用户是否配置了可用的 Windows Hello（PIN / 指纹 / 人脸）。"""
    return _run_hello_ps(["-Mode", "check"], timeout=15) == "Available"


def hello_verify(reason: str) -> bool:
    """弹 Windows Hello 在场确认；通过返回 True。不可用/取消/超时均 False。"""
    res = _run_hello_ps(["-Mode", "verify", "-Reason", reason or "Unlock kp-broker vault"], timeout=60)
    return res == "Verified"
