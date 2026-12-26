# -*- coding: utf-8 -*-
"""GitHub Action 的参数入口。

action.yml 把所有输入通过环境变量传入；这里负责按命令行引号规则拆成参数，
再启动 `python -m certdiag`。不经过 PowerShell 字符串拼接，也不把带空格路径
错误地按空白切开。
"""
from __future__ import annotations

import os
import subprocess
import sys


def split_args(text: str) -> list[str]:
    """按 POSIX 风格引号拆分，但保留 Windows 反斜杠。

    支持：
        --no-probe
        "C:\\Program Files\\app.exe"
        --sarif "C:\\Program Files\\out.sarif"
    不支持嵌套引号；引号未闭合直接报错。
    """
    out: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    for ch in text or "":
        if quote:
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
        elif ch in ("'", '"'):
            quote = ch
        elif ch.isspace():
            if buf:
                out.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if quote:
        raise ValueError("引号未闭合")
    if buf:
        out.append("".join(buf))
    return out


def build_command(paths: list[str], extra: list[str], fail_on: str,
                  sarif: str) -> list[str]:
    if not paths:
        raise ValueError("paths 为空")
    if fail_on not in ("invalid", "unknown", "none"):
        raise ValueError("fail-on 必须是 invalid、unknown 或 none")
    return [sys.executable, "-m", "certdiag", *paths,
            "--fail-on", fail_on, "--sarif", sarif, *extra]


def main() -> int:
    try:
        paths = split_args(os.environ.get("CERTDIAG_PATHS", ""))
        extra = split_args(os.environ.get("CERTDIAG_ARGS", ""))
        fail_on = (os.environ.get("CERTDIAG_FAIL_ON") or "invalid").strip()
        sarif = os.environ.get("CERTDIAG_SARIF") or "certdiag.sarif"
        cmd = build_command(paths, extra, fail_on, sarif)
    except ValueError as e:
        print(f"[certdiag action] {e}", file=sys.stderr)
        return 2
    return subprocess.run(cmd).returncode


if __name__ == "__main__":
    raise SystemExit(main())
