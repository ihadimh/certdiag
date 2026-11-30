"""benchmark.py — 小语料基准：每类样本跑一遍，输出判对/判错

语料来源：
    1. 系统文件（cmd.exe / audiodg.exe，按当前 Windows 构建）
    2. samples/signed_ok.exe、samples/tampered.exe（如存在）
    3. 程序生成：目录副本、无签名副本、畸形 PE、非 PE、截断 PE

用法：
    python tools/benchmark.py                    # 生成到 dist/benchmark-corpus，打印表格
    python tools/benchmark.py --json dist/b.json # 同时写结构化结果
    python tools/benchmark.py --fail            # 有判错时退出码 1

注意：这是小语料（v0.1），不是统计意义上的准确率；
系统文件的行为会随 Windows 构建变化，结果需连同环境一起看。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from certdiag.cli import close_worker, diagnose_one  # noqa: E402
from certdiag.pe import inspect as pe_inspect  # noqa: E402

SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
CMD = SYSTEM32 / "cmd.exe"
AUDIODG = SYSTEM32 / "audiodg.exe"
SAMPLES = ROOT / "samples"


def build_pe(*, magic: int = 0x10B, size_of_image: int = 0x2000,
             section_va: int = 0x1000, nsec: int = 1, vsize: int = 0x100) -> bytes:
    """构造最小 PE；参数不对时用于制造结构异常。"""
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    e = 0x40
    struct.pack_into("<I", data, 0x3C, e)
    data[e:e + 4] = b"PE\0\0"
    coff = e + 4
    struct.pack_into("<HHIIIHH", data, coff, 0x14C, nsec, 0, 0, 0, 0xE0, 0x0102)
    opt = coff + 20
    struct.pack_into("<H", data, opt, magic)
    struct.pack_into("<I", data, opt + 16, 0x1000)
    struct.pack_into("<I", data, opt + 28, 0x400000)
    struct.pack_into("<I", data, opt + 32, 0x1000)
    struct.pack_into("<I", data, opt + 36, 0x200)
    struct.pack_into("<I", data, opt + 56, size_of_image)
    struct.pack_into("<I", data, opt + 60, 0x400)
    struct.pack_into("<I", data, opt + 92, 16)
    if nsec:
        sec = opt + 0xE0
        data[sec:sec + 8] = b".text\0\0\0"
        struct.pack_into("<I", data, sec + 8, vsize)
        struct.pack_into("<I", data, sec + 12, section_va)
        struct.pack_into("<I", data, sec + 16, 0x200)
        struct.pack_into("<I", data, sec + 20, 0x200)
        struct.pack_into("<I", data, sec + 36, 0x60000020)
    return bytes(data)


def _write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def build_corpus(out: Path, per_class: int = 10) -> list[tuple[str, Path, set[str], set[str] | None]]:
    """返回 (name, path, 期望 verdict 集合, 期望 category 集合或 None)。

    每个类别生成 per_class 个样本。目录/签名/过期样本是同一文件的副本
    （系统里可用的独立样本有限），其余类别是真正不同的构造。
    """
    out.mkdir(parents=True, exist_ok=True)
    cases: list[tuple[str, Path, set[str], set[str] | None]] = []

    if CMD.exists():
        base = CMD.read_bytes()
        for i in range(1, per_class + 1):
            cases.append((f"catalog_{i}", _write(out / f"catalog_{i}.exe", base),
                          {"valid"}, {"catalog_only_trust"}))
        for i in range(1, per_class + 1):
            data = base + bytes([i % 251 + 1]) * (i + 1)
            cases.append((f"unsigned_{i}", _write(out / f"unsigned_{i}.exe", data),
                          {"unknown"}, {"no_signature"}))

    malformed_kwargs = [
        {"section_va": 0x3000},
        {"section_va": 0x1001},
        {"size_of_image": 0},
        {"size_of_image": 0x100},
        {"magic": 0x999},
        {"nsec": 0},
        {"vsize": 0x20000},
        {"size_of_image": 0x1000, "section_va": 0x2000},
        {"size_of_image": 0x800, "section_va": 0x1000},
        {"size_of_image": 0x800, "section_va": 0x800, "vsize": 0x1000},
    ]
    for i in range(per_class):
        kw = dict(malformed_kwargs[i % len(malformed_kwargs)])
        if i >= len(malformed_kwargs):
            kw["magic"] = 0x200 + i       # 追加变体，保证字节不同
        data = build_pe(**kw)
        p = _write(out / f"malformed_{i + 1}.exe", data)
        cases.append((f"malformed_{i + 1}", p, {"unknown"}, {"suspect_pe_structure"}))

    for i in range(1, per_class + 1):
        junk = bytes([(i * 7) % 251]) * (0x40 + i)
        cases.append((f"not_pe_{i}", _write(out / f"not_pe_{i}.exe", b"MZ" + junk),
                      {"unknown"}, {"not_pe_file"}))
    base_pe = build_pe()
    for i in range(1, per_class + 1):
        cut = 0x120 + (i - 1) * 8
        cases.append((f"truncated_{i}", _write(out / f"truncated_{i}.exe", base_pe[:cut]),
                      {"unknown"}, {"corrupt_pe"}))

    signed = SAMPLES / "signed_ok.exe"
    tampered = SAMPLES / "tampered.exe"
    if signed.exists():
        data = signed.read_bytes()
        for i in range(1, per_class + 1):
            cases.append((f"signed_{i}", _write(out / f"signed_{i}.exe", data),
                          {"valid"}, None))
    if tampered.exists():
        data = tampered.read_bytes()
        for i in range(1, per_class + 1):
            cases.append((f"tampered_{i}", _write(out / f"tampered_{i}.exe", data),
                          {"invalid"}, None))
    if AUDIODG.exists():
        data = AUDIODG.read_bytes()
        for i in range(1, per_class + 1):
            cases.append((f"expired_ts_{i}", _write(out / f"expired_ts_{i}.exe", data),
                          {"valid"}, None))

    return cases


def run_cases(cases, *, offline: bool = True, no_probe: bool = True) -> list[dict]:
    results = []
    try:
        for name, path, exp_v, exp_c in cases:
            rep = diagnose_one(path, offline=offline, no_probe=no_probe, timeout=5,
                               revoke_mode="off", revoke_timeout=5)
            diag = rep.get("diagnosis") or {}
            verdict = diag.get("verdict")
            category = diag.get("category")
            ok = verdict in exp_v and (exp_c is None or category in exp_c)
            results.append({
                "name": name,
                "path": str(path),
                "expected_verdict": sorted(exp_v),
                "expected_category": sorted(exp_c) if exp_c else None,
                "verdict": verdict,
                "category": category,
                "confidence": diag.get("confidence"),
                "cause": diag.get("cause"),
                "ok": ok,
            })
    finally:
        close_worker()
    return results


def matrix(results: list[dict]) -> dict:
    """expected verdict -> actual verdict 计数。"""
    m: dict[str, Counter] = defaultdict(Counter)
    for r in results:
        exp = "/".join(r["expected_verdict"])
        m[exp][r["verdict"]] += 1
    return {k: dict(v) for k, v in m.items()}


def print_report(results: list[dict]) -> None:
    ok = sum(1 for r in results if r["ok"])
    print(f"样本 {len(results)}，判对 {ok}，判错 {len(results) - ok}\n")
    width = max(len(r["name"]) for r in results) + 2
    print(f"{'样本':<{width}} {'期望':<8} {'实际':<8} {'分类':<32} {'置信度':<7} 结果")
    print("-" * (width + 70))
    for r in results:
        print(f"{r['name']:<{width}} {'/'.join(r['expected_verdict']):<8} "
              f"{str(r['verdict']):<8} {str(r['category']):<32} "
              f"{str(r['confidence']):<7} {'✅' if r['ok'] else '❌'}")
    print("\n混淆矩阵（期望 → 实际）：")
    for exp, row in matrix(results).items():
        print(f"  {exp:<12} {row}")

    bad = [r for r in results if not r["ok"]]
    if bad:
        print("\n判错明细：")
        for r in bad:
            print(f"  - {r['name']}: 期望 {r['expected_verdict']}，"
                  f"实际 {r['verdict']}/{r['category']}；{r['cause']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="certdiag 小语料基准")
    ap.add_argument("--out", default=str(ROOT / "dist" / "benchmark-corpus"),
                    help="语料输出目录")
    ap.add_argument("--json", help="把结构化结果写到 JSON")
    ap.add_argument("--per-class", type=int, default=10, help="每个类别生成几个样本（默认 10）")
    ap.add_argument("--keep", action="store_true", help="保留语料目录")
    ap.add_argument("--fail", action="store_true", help="有判错时退出码 1")
    args = ap.parse_args(argv)

    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    cases = build_corpus(out, args.per_class)
    if not cases:
        print("没有可用语料（缺少系统文件/样本）", file=sys.stderr)
        return 2

    # 先自检畸形样本确实被 pe.py 标出异常，避免"归因对了但原因不对"
    for name, path, _, _ in cases:
        if name.startswith("malformed_"):
            info = pe_inspect(str(path))
            if not info.get("anomalies"):
                print(f"[警告] {name} 没有触发 PE 异常检测", file=sys.stderr)

    results = run_cases(cases)
    print_report(results)

    if args.json:
        payload = {
            "tool_version": __import__("certdiag").__version__,
            "generated_at": __import__("datetime").datetime.now().astimezone().isoformat(timespec="seconds"),
            "host": {"system": os.environ.get("OS", ""), "python": sys.version.split()[0]},
            "count": len(results),
            "passed": sum(1 for r in results if r["ok"]),
            "matrix": matrix(results),
            "results": results,
        }
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON: {args.json}")

    if not args.keep:
        shutil.rmtree(out, ignore_errors=True)
    bad = sum(1 for r in results if not r["ok"])
    return 1 if (args.fail and bad) else 0


if __name__ == "__main__":
    sys.exit(main())
