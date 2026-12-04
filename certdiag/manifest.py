"""manifest.py — 发布清单（manifest）校验

这不是“文件签名”的替代，而是补上发布集这一层：

    Authenticode：这个文件被某个受信证书签过
    manifest     ：这个文件属于这次发布，且发布清单由预期密钥签过

纯 Python 部分（解析/路径/哈希/摘要）不依赖 Windows，便于单测；
签名验证调用外部 minisign；单文件归因由 manifest_cli 复用 diagnose_one。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .errors import ManifestError

SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_FILES = 100_000
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ManifestFile:
    path: str
    sha256: str
    size: int | None = None


@dataclass
class Manifest:
    path: Path
    raw: bytes
    product: str | None
    version: str | None
    publisher_sha256: str | None
    files: list[ManifestFile] = field(default_factory=list)


def _pairs(pairs):
    """JSON 重复键拒绝：否则后一个值会静默覆盖前一个。"""
    out = {}
    for k, v in pairs:
        if k in out:
            raise ManifestError(f"manifest 有重复键：{k}")
        out[k] = v
    return out


def normalize_rel(path: str) -> str:
    """把清单路径规整成 posix 相对路径；拒绝越界/绝对路径。"""
    if not isinstance(path, str) or not path.strip():
        raise ManifestError("文件路径不能为空")
    p = path.replace("\\", "/").strip()
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        raise ManifestError(f"不允许绝对路径：{path}")
    pp = PurePosixPath(p)
    if pp.is_absolute() or any(part in ("", ".", "..") for part in pp.parts):
        raise ManifestError(f"路径不合法（含 .. / 空段）：{path}")
    return pp.as_posix()


def _validate_sha(value, field_name: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value.lower()):
        raise ManifestError(f"{field_name} 必须是 64 位 hex SHA256")
    return value.lower()


def load_manifest(path: str | os.PathLike) -> Manifest:
    p = Path(path)
    try:
        size = p.stat().st_size
    except OSError as e:
        raise ManifestError(f"读不到 manifest：{e}") from e
    if size > MAX_MANIFEST_BYTES:
        raise ManifestError(f"manifest 过大（{size} 字节，上限 {MAX_MANIFEST_BYTES}）")
    try:
        raw = p.read_bytes()
    except OSError as e:
        raise ManifestError(f"读不到 manifest：{e}") from e
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_pairs)
    except UnicodeDecodeError as e:
        raise ManifestError("manifest 不是 UTF-8") from e
    except json.JSONDecodeError as e:
        raise ManifestError(f"manifest 不是合法 JSON：{e}") from e
    except ManifestError:
        raise
    if not isinstance(data, dict):
        raise ManifestError("manifest 顶层必须是对象")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ManifestError(f"不支持的 schema_version：{data.get('schema_version')!r}")

    product = data.get("product")
    version = data.get("version")
    if product is not None and not isinstance(product, str):
        raise ManifestError("product 必须是字符串")
    if version is not None and not isinstance(version, str):
        raise ManifestError("version 必须是字符串")

    publisher_sha256 = None
    publisher = data.get("publisher")
    if publisher is not None:
        if not isinstance(publisher, dict):
            raise ManifestError("publisher 必须是对象")
        if publisher.get("sha256") is not None:
            publisher_sha256 = _validate_sha(publisher["sha256"], "publisher.sha256").upper()

    files_data = data.get("files")
    if not isinstance(files_data, list):
        raise ManifestError("files 必须是数组")
    if len(files_data) > MAX_FILES:
        raise ManifestError(f"files 过多（{len(files_data)}，上限 {MAX_FILES}）")

    files: list[ManifestFile] = []
    seen: dict[str, str] = {}
    for i, item in enumerate(files_data):
        if not isinstance(item, dict):
            raise ManifestError(f"files[{i}] 必须是对象")
        rel = normalize_rel(item.get("path"))
        sha = _validate_sha(item.get("sha256"), f"files[{i}].sha256")
        size = item.get("size")
        if size is not None:
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise ManifestError(f"files[{i}].size 必须是非负整数")
        key = os.path.normcase(rel)
        if key in seen:
            raise ManifestError(f"文件路径重复（大小写不敏感）：{rel} 与 {seen[key]}")
        seen[key] = rel
        files.append(ManifestFile(path=rel, sha256=sha, size=size))

    return Manifest(path=p.resolve(), raw=raw, product=product, version=version,
                    publisher_sha256=publisher_sha256, files=files)


def resolve_member(root: str | os.PathLike, rel: str) -> Path:
    """把清单相对路径解析到 root 内；拒绝越界、symlink、junction。"""
    root_p = Path(root).resolve()
    if not root_p.is_dir():
        raise ManifestError(f"root 不是目录：{root}")
    candidate = root_p.joinpath(*PurePosixPath(rel).parts)
    try:
        resolved = candidate.resolve(strict=False)
    except OSError as e:
        raise ManifestError(f"路径无法解析：{rel}（{e}）") from e
    try:
        resolved.relative_to(root_p)
    except ValueError as e:
        raise ManifestError(f"路径越界：{rel}") from e

    # 逐段检查 symlink / Windows reparse point，避免 root 内链接指向外部
    cur = root_p
    for part in PurePosixPath(rel).parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError:
            break
        if cur.is_symlink() or (getattr(st, "st_file_attributes", 0) & 0x400):
            raise ManifestError(f"不允许 symlink/junction：{rel}")
    return resolved


def sha256_file(path: str | os.PathLike, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def scan_extras(root: str | os.PathLike, expected: set[str],
                ignore: list[str] | None = None) -> list[str]:
    """列出 root 下不在清单里的普通文件；跳过 symlink/reparse。"""
    root_p = Path(root).resolve()
    ignore = ignore or []
    extras: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root_p, followlinks=False):
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        for name in filenames:
            p = Path(dirpath) / name
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if p.is_symlink() or (getattr(st, "st_file_attributes", 0) & 0x400):
                continue
            rel = p.relative_to(root_p).as_posix()
            if os.path.normcase(rel) in expected:
                continue
            if any(_match_ignore(rel, pat) for pat in ignore):
                continue
            extras.append(rel)
    return sorted(extras)


def _match_ignore(rel: str, pattern: str) -> bool:
    import fnmatch
    return fnmatch.fnmatchcase(rel, pattern) or fnmatch.fnmatchcase(PurePosixPath(rel).name, pattern)


def _find_minisign(explicit: str | None = None) -> str | None:
    """Find minisign without trusting the current directory.

    Windows executable search can prefer the current directory. A manifest
    verifier must never run a binary that happened to be dropped next to the
    manifest; only absolute PATH entries are considered.
    """
    if explicit:
        return str(Path(explicit).resolve())
    cwd = Path.cwd().resolve()
    dirs: list[str] = []
    for entry in (os.environ.get("PATH") or "").split(os.pathsep):
        if not entry:
            continue
        p = Path(entry)
        if not p.is_absolute():
            continue
        try:
            if p.resolve() == cwd:
                continue
        except OSError:
            continue
        dirs.append(str(p))
    search = os.pathsep.join(dirs)
    for name in ("minisign", "minisign.exe"):
        exe = shutil.which(name, path=search)
        if not exe:
            continue
        rp = Path(exe).resolve()
        if rp.parent == cwd:
            continue
        return str(rp)
    return None


def verify_minisign(manifest: str | os.PathLike, signature: str | os.PathLike,
                    pubkey: str | os.PathLike, minisign: str | None = None) -> dict:
    """调用 minisign 验证 manifest。返回 {status, detail, command?}。"""
    sig = Path(signature)
    if not sig.is_file():
        return {"status": "missing", "detail": f"签名文件不存在：{sig}"}
    key = Path(pubkey)
    if not key.is_file():
        return {"status": "error", "detail": f"公钥文件不存在：{key}"}
    exe = _find_minisign(minisign)
    if not exe:
        return {"status": "unavailable", "detail": "未找到 minisign，无法验证 manifest 签名"}
    cmd = [exe, "-Vm", str(manifest), "-p", str(key), "-x", str(sig)]
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=30, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"status": "error", "detail": f"minisign 执行失败：{e}"}
    if proc.returncode == 0:
        out = (proc.stdout or "").strip()
        detail = out.splitlines()[-1] if out else "签名验证通过"
        return {"status": "verified", "detail": detail}
    detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
    return {"status": "failed", "detail": detail[-500:] or f"minisign 退出码 {proc.returncode}"}
