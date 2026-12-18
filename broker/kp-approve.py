#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kp-approve.py —— 借用 keypaste 的「审批卡」：broker 在未知目标（或需要人工确认的请求）
时弹一张置顶小卡片，人点一次。结果用 stdout 回给 broker：once / until_lock / deny。

- 45 秒（--timeout）没人点 → deny（默认拒绝，不是默认放行）。
- 卡片只显示条目 / 动作 / 目标主机 / 命令摘要，不显示任何密码。
- 供 kp-broker 通过子进程调用；不直接由人使用。
"""
from __future__ import annotations

import argparse
import sys
import tkinter as tk
from tkinter import ttk


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--entry", required=True)
    ap.add_argument("--action", default="exec")
    ap.add_argument("--host", default="")
    ap.add_argument("--detail", default="")
    ap.add_argument("--timeout", type=int, default=45)
    a = ap.parse_args()

    root = tk.Tk()
    root.withdraw()
    top = tk.Toplevel(root)
    top.title("凭证桥 · 审批")
    top.attributes("-topmost", True)
    top.resizable(False, False)
    top.protocol("WM_DELETE_WINDOW", lambda: answer("deny"))
    state = {"choice": None}

    def answer(choice: str) -> None:
        if state["choice"] is not None:
            return
        state["choice"] = choice
        root.destroy()

    frm = ttk.Frame(top, padding=16)
    frm.pack(fill="both", expand=True)
    ttk.Label(frm, text="AI 想使用一条凭据", font=("Microsoft YaHei UI", 11, "bold")).pack(anchor="w")
    lines = [
        f"条目：{a.entry}",
        f"动作：{a.action}" + (f"　目标：{a.host}" if a.host else ""),
    ]
    for k, v in enumerate(lines):
        ttk.Label(frm, text=v, font=("Microsoft YaHei UI", 10)).pack(anchor="w", pady=(8 if k == 0 else 2, 0))
    if a.detail:
        detail = a.detail if len(a.detail) <= 300 else a.detail[:300] + "…"
        box = tk.Text(frm, width=64, height=4, wrap="char", foreground="#444")
        box.insert("1.0", detail)
        box.configure(state="disabled")
        box.pack(anchor="w", pady=(6, 0))
        ttk.Label(frm, text="（以上是 AI 的说明，未经核验，只是参考）", foreground="#888").pack(anchor="w")
    row = ttk.Frame(frm)
    row.pack(fill="x", pady=(14, 0))
    b_deny = ttk.Button(row, text="拒绝", command=lambda: answer("deny"))
    b_once = ttk.Button(row, text="允许这一次", command=lambda: answer("once"))
    b_until = ttk.Button(row, text="锁定前一直允许", command=lambda: answer("until_lock"))
    b_deny.pack(side="left")
    b_until.pack(side="right")
    b_once.pack(side="right", padx=(0, 6))
    top.bind("<Escape>", lambda e: answer("deny"))
    top.update_idletasks()
    w, h = top.winfo_width(), top.winfo_height()
    sw, sh = top.winfo_screenwidth(), top.winfo_screenheight()
    top.geometry(f"+{max(0, sw - w - 40)}+{max(0, sh - h - 90)}")

    def tick(left: int) -> None:
        if state["choice"] is not None:
            return
        if left <= 0:
            answer("deny")
            return
        top.after(1000, tick, left - 1)

    top.after(200, tick, int(a.timeout))
    root.mainloop()
    sys.stdout.write((state["choice"] or "deny") + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
