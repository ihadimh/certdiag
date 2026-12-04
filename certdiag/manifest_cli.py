"""manifest_cli.py — `certdiag verify-manifest` 子命令

Phase 1：
    JSON manifest + SHA256 + minisign 签名（--pubkey pin）
    逐文件复用 diagnose_one，输出 console / JSON / Markdown
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .errors import ManifestError, UnsupportedPlatformError
from .manifest import (load_manifest, resolve_member, scan_extras,
                       sha256_file, verify_minisign)


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="certdiag verify-manifest",
        description="验证发布清单：manifest 签名 + 每个文件的 SHA256 + 单文件签名归因")
    ap.add_argument("manifest", help="manifest JSON 路径")
    ap.add_argument("--root", help="文件根目录（默认 manifest 所在目录）")
    ap.add_argument("--pubkey", help="minisign 公钥（签名验证必需；与 --unsigned 二选一）")
    ap.add_argument("--signature", help="签名文件（默认 <manifest>.minisig）")
    ap.add_argument("--minisign", help="minisign 可执行文件路径（默认 PATH）")
    ap.add_argument("--unsigned", action="store_true",
                    help="不验 manifest 签名，只验哈希；结果标记为未认证（退出码 2）")
    ap.add_argument("--hash-only", action="store_true",
                    help="只验哈希，不跑单文件签名诊断")
    ap.add_argument("--strict-extra", action="store_true",
                    help="root 下清单外文件也算失败（默认只警告）")
    ap.add_argument("--require-valid-signature", action="store_true",
                    help="清单内 PE 的 Authenticode 必须是 valid，否则失败")
    ap.add_argument("--ignore", action="append", default=[],
                    help="扫描 extra 时忽略的 glob（可重复）")
    ap.add_argument("--json", help="写结构化 JSON 报告")
    ap.add_argument("--md", help="写 Markdown 报告")
    ap.add_argument("--offline", action="store_true", help="透传给单文件诊断")
    ap.add_argument("--no-probe", action="store_true", help="透传给单文件诊断")
    ap.add_argument("--revoke", choices=["off", "cache", "auto", "online"], default="cache",
                    help="透传给单文件诊断（默认 off，保证可复现）")
    ap.add_argument("--catalog", action="store_true", help="透传给单文件诊断")
    ap.add_argument("--timestamp", action="store_true", help="透传给单文件诊断")
    ap.add_argument("--tsa-revoke", action="store_true",
                    help="时间戳解析时同时检查 TSA 证书吊销（联网、较慢）")
    ap.add_argument("--allow-private", action="store_true", help="透传给单文件诊断")
    ap.add_argument("--timeout", type=float, default=5.0, help="单文件诊断超时秒数")
    ap.add_argument("--revoke-timeout", type=float, default=5.0, help="吊销查询超时秒数")
    ap.add_argument("--trace", action="store_true", help="透传给单文件诊断")
    ap.add_argument("--version", action="version", version=f"certdiag verify-manifest {__version__}")
    return ap


def _signature_status(args, manifest_path: Path) -> dict:
    if args.unsigned:
        return {"status": "unsigned", "detail": "--unsigned：只验哈希，未认证发布者"}
    if not args.pubkey:
        return {"status": "error", "detail": "需要 --pubkey，或显式加 --unsigned"}
    sig = Path(args.signature) if args.signature else Path(str(manifest_path) + ".minisig")
    return verify_minisign(manifest_path, sig, args.pubkey, args.minisign)


def _diagnose(path: Path, args) -> dict:
    from .cli import diagnose_one

    return diagnose_one(
        path,
        offline=args.offline,
        no_probe=args.no_probe,
        timeout=args.timeout,
        force_catalog=args.catalog,
        force_timestamp=args.timestamp,
        revoke_mode=args.revoke,
        allow_private=args.allow_private,
        strict=False,
        trace=args.trace,
        revoke_timeout=args.revoke_timeout,
        tsa_revoke=args.tsa_revoke,
    )


def _worker_close() -> None:
    try:
        from .cli import close_worker
        close_worker()
    except Exception:  # noqa: BLE001
        pass


def _run(args) -> int:
    try:
        manifest = load_manifest(args.manifest)
    except ManifestError as e:
        print(f"[错误] {e}", file=sys.stderr)
        return 3

    if args.unsigned and args.pubkey:
        print("[错误] --unsigned 与 --pubkey 不能同时使用", file=sys.stderr)
        return 3
    if args.hash_only and args.require_valid_signature:
        print("[错误] --hash-only 无法检查签名，不能与 --require-valid-signature 同用",
              file=sys.stderr)
        return 3
    if args.hash_only and manifest.publisher_sha256:
        print("[错误] manifest 要求校验发布者证书，不能与 --hash-only 同用", file=sys.stderr)
        return 3

    root = Path(args.root).resolve() if args.root else manifest.path.parent
    if not root.is_dir():
        print(f"[错误] root 不是目录：{root}", file=sys.stderr)
        return 3

    sig = _signature_status(args, manifest.path)
    if sig["status"] in ("unavailable", "error"):
        print(f"[错误] {sig['detail']}", file=sys.stderr)
        return 3

    if not args.hash_only and sys.platform != "win32":
        print("[错误] 单文件签名诊断仅支持 Windows；非 Windows 请用 --hash-only",
              file=sys.stderr)
        return 3

    results = []
    hard_fail = False
    invalid_required = False
    unknown_count = 0
    expected_keys: set[str] = set()

    try:
        for mf in manifest.files:
            expected_keys.add(os.path.normcase(mf.path))
            row = {
                "path": mf.path,
                "status": "match",
                "expected_sha256": mf.sha256,
                "actual_sha256": None,
                "expected_size": mf.size,
                "actual_size": None,
                "diagnosis": None,
                "error": None,
            }
            try:
                full = resolve_member(root, mf.path)
            except ManifestError as e:
                row["status"] = "error"
                row["error"] = str(e)
                hard_fail = True
                results.append(row)
                continue

            if not full.is_file():
                row["status"] = "missing"
                hard_fail = True
                results.append(row)
                continue

            try:
                st = full.stat()
                row["actual_size"] = st.st_size
                if mf.size is not None and st.st_size != mf.size:
                    row["status"] = "hash_mismatch"
                    row["error"] = f"大小不符：期望 {mf.size}，实际 {st.st_size}"
                    hard_fail = True
                    results.append(row)
                    continue
                actual = sha256_file(full)
                row["actual_sha256"] = actual
                if actual.lower() != mf.sha256:
                    row["status"] = "hash_mismatch"
                    row["error"] = "SHA256 不符"
                    hard_fail = True
                    results.append(row)
                    continue
            except OSError as e:
                row["status"] = "error"
                row["error"] = f"读取失败：{e}"
                hard_fail = True
                results.append(row)
                continue

            if not args.hash_only:
                try:
                    rep = _diagnose(full, args)
                except UnsupportedPlatformError as e:
                    row["status"] = "error"
                    row["error"] = str(e)
                    hard_fail = True
                    results.append(row)
                    continue
                except Exception as e:  # noqa: BLE001
                    row["error"] = f"签名诊断失败：{e}"
                    if manifest.publisher_sha256:
                        row["status"] = "error"
                        hard_fail = True
                    else:
                        row["status"] = "match"
                        unknown_count += 1
                    results.append(row)
                    continue

                row["diagnosis"] = rep
                diag = rep.get("diagnosis") or {}
                verdict = diag.get("verdict")
                if args.require_valid_signature and verdict != "valid":
                    row["status"] = "signature_invalid"
                    row["error"] = f"签名结论不是 valid（{verdict or 'unknown'}）"
                    invalid_required = True
                    # 不要求签名时，哈希匹配仍算 match；诊断作为证据附上
                if manifest.publisher_sha256:
                    signer = (rep.get("signature") or {}).get("signer") or {}
                    thumb = str(signer.get("thumbprint") or "").upper()
                    if thumb != manifest.publisher_sha256:
                        row["status"] = "signer_mismatch"
                        row["error"] = (f"签名者证书指纹不符：期望 {manifest.publisher_sha256}，"
                                        f"实际 {thumb or '无签名者'}")
                        hard_fail = True
                if verdict in ("unknown",):
                    unknown_count += 1
            results.append(row)
    finally:
        if not args.hash_only:
            _worker_close()

    ignore = list(args.ignore)
    ignore += [manifest.path.name]
    if args.signature:
        ignore.append(Path(args.signature).name)
    else:
        ignore.append(manifest.path.name + ".minisig")
    if args.pubkey:
        ignore.append(Path(args.pubkey).name)
    for out in (args.json, args.md):
        if out:
            try:
                ignore.append(Path(out).resolve().relative_to(root).as_posix())
            except ValueError:
                pass

    extras = scan_extras(root, expected_keys, ignore)
    extras_keys = {os.path.normcase(x) for x in extras}
    if args.strict_extra and extras:
        hard_fail = True

    missing = sum(1 for r in results if r["status"] == "missing")
    hash_mismatch = sum(1 for r in results if r["status"] == "hash_mismatch")
    signer_mismatch = sum(1 for r in results if r["status"] == "signer_mismatch")
    errors = sum(1 for r in results if r["status"] == "error")
    invalid_sig = sum(1 for r in results if r["status"] == "signature_invalid")
    matched = sum(1 for r in results if r["status"] == "match")

    if sig["status"] == "failed":
        verdict = "fail"
    elif sig["status"] == "missing":
        verdict = "fail"
    elif hard_fail or invalid_required:
        verdict = "fail"
    elif sig["status"] in ("unsigned", "missing"):
        verdict = "unknown"
    else:
        verdict = "pass"

    summary = {
        "expected": len(results),
        "matched": matched,
        "missing": missing,
        "hash_mismatch": hash_mismatch,
        "signer_mismatch": signer_mismatch,
        "signature_invalid": invalid_sig,
        "errors": errors,
        "unknown": unknown_count,
        "extra": len(extras),
        "extra_strict": bool(args.strict_extra and extras),
        "signature": sig["status"],
        "verdict": verdict,
    }

    payload = {
        "schema_version": 1,
        "kind": "manifest_verification",
        "tool": "certdiag",
        "tool_version": __version__,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "manifest": {
            "path": str(manifest.path),
            "product": manifest.product,
            "version": manifest.version,
            "file_count": len(manifest.files),
            "publisher_sha256": manifest.publisher_sha256,
        },
        "root": str(root),
        "signature": sig,
        "summary": summary,
        "files": results,
        "extras": extras,
    }

    _print_report(payload)

    if args.json:
        try:
            Path(args.json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json).write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                                       encoding="utf-8")
            print(f"\nJSON 报告已写入：{args.json}")
        except OSError as e:
            print(f"[错误] 无法写入 JSON：{e}", file=sys.stderr)
            return 3
    if args.md:
        try:
            Path(args.md).parent.mkdir(parents=True, exist_ok=True)
            Path(args.md).write_text(_render_md(payload), encoding="utf-8")
            print(f"Markdown 报告已写入：{args.md}")
        except OSError as e:
            print(f"[错误] 无法写入 Markdown：{e}", file=sys.stderr)
            return 3

    if sig["status"] in ("unavailable", "error"):
        return 3
    if sig["status"] == "failed" or sig["status"] == "missing" or hard_fail or invalid_required:
        return 1
    if sig["status"] == "unsigned":
        return 2
    return 0


def _print_report(payload: dict) -> None:
    m = payload["manifest"]
    s = payload["summary"]
    print(f"清单：{m['path']}")
    if m.get("product") or m.get("version"):
        print(f"产品：{m.get('product') or '-'} {m.get('version') or ''}".rstrip())
    print(f"签名：{payload['signature']['status']} — {payload['signature']['detail']}")
    print(f"根目录：{payload['root']}")
    print(f"共 {s['expected']} 个文件：匹配 {s['matched']}  "
          f"缺失 {s['missing']}  哈希不符 {s['hash_mismatch']}  "
          f"签名者不符 {s['signer_mismatch']}  错误 {s['errors']}")
    if s.get("unknown"):
        print(f"签名结论未知：{s['unknown']} 个（未要求 --require-valid-signature 时不算失败）")
    if s["extra"]:
        print(f"清单外文件：{s['extra']} 个"
              + ("（--strict-extra：失败）" if s["extra_strict"] else "（仅警告）"))
    print("-" * 78)
    for r in payload["files"]:
        mark = {"match": "✅", "missing": "❌", "hash_mismatch": "❌",
                "signer_mismatch": "❌", "signature_invalid": "❌",
                "error": "⚠️"}.get(r["status"], "·")
        diag = r.get("diagnosis") or {}
        d = diag.get("diagnosis") or {}
        cat = d.get("category") or ("hash-only" if r["status"] == "match" else "")
        print(f"{mark} {r['status']:<18} {cat:<28} {r['path']}"
              + (f"  — {r['error']}" if r.get("error") else ""))
    if payload["extras"]:
        print("\n清单外文件：")
        for x in payload["extras"]:
            print(f"  ⚠️ {x}")
    print(f"\n结论：{s['verdict']}")


def _render_md(payload: dict) -> str:
    m = payload["manifest"]
    s = payload["summary"]
    lines = [
        f"# Manifest 验证：{m['path']}",
        "",
        f"- 产品：{m.get('product') or '-'} {m.get('version') or ''}".rstrip(),
        f"- 根目录：`{payload['root']}`",
        f"- 签名：**{payload['signature']['status']}** — {payload['signature']['detail']}",
        f"- 结论：**{s['verdict']}**",
        "",
        "## 摘要",
        "",
        "| 期望 | 匹配 | 缺失 | 哈希不符 | 签名者不符 | 错误 | 清单外 |",
        "|---:|---:|---:|---:|---:|---:|---:|",
        f"| {s['expected']} | {s['matched']} | {s['missing']} | {s['hash_mismatch']} | "
        f"{s['signer_mismatch']} | {s['errors']} | {s['extra']} |",
        "",
        "## 文件",
        "",
        "| 状态 | 路径 | 分类 | 置信度 | 说明 |",
        "|---|---|---|---|---|",
    ]
    for r in payload["files"]:
        d = ((r.get("diagnosis") or {}).get("diagnosis") or {})
        why = (r.get("error") or d.get("cause") or "").replace("|", "\\|")
        lines.append(
            f"| {r['status']} | `{r['path']}` | `{d.get('category') or '-'}` | "
            f"{d.get('confidence') or '-'} | {why} |")
    if payload["extras"]:
        lines += ["", "## 清单外文件", ""]
        lines += [f"- `{x}`" for x in payload["extras"]]
    lines += [
        "",
        "> manifest 只证明“这批文件与签名清单一致”，不证明发布者可信；",
        "> 必须用 `--pubkey` pin 住预期密钥。",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return _run(args)
    except ManifestError as e:
        print(f"[错误] {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
