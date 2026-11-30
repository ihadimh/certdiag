"""pe.py — PE 结构合理性探测

为什么需要它：
    Get-AuthenticodeSignature 对"打不开的文件"只返回 UnknownError 或 NotSigned。
    直接按这个状态归因，会把**损坏的 exe** 说成"这个文件类型没有签名概念"，
    把**被截断的程序**说成"没有签名"——两者都是错的。

这里做三类检查，不模拟加载器：
    1. 基本结构：MZ / PE 签名 / 可选头魔数 / 数据目录是否完整
    2. 节表：原始数据是否越界；VirtualAddress / VirtualSize 与 SizeOfImage 是否自相矛盾
    3. 证书表：偏移+长度是否落在文件内；签名后是否有追加数据

发现不合理字段时写入 anomalies。它只表示"结构可疑"，不等于恶意；
归因层会据此把结论降为 suspect_pe_structure，而不是硬说签名有问题。
"""
from __future__ import annotations

import os
import struct

# 只有这些扩展名才"应该"是 PE；.ps1/.msi/.cat 是别的签名形态
PE_EXTS = {".exe", ".dll", ".sys", ".efi", ".ocx", ".cpl", ".scr", ".drv"}


def looks_like_pe_name(path: str) -> bool:
    return os.path.splitext(str(path))[1].lower() in PE_EXTS


def _anomaly(out: dict, msg: str) -> None:
    if len(out["anomalies"]) < 20:
        out["anomalies"].append(msg)


def inspect(path: str) -> dict:
    """返回 {is_pe, truncated, anomalies, reason, cert_end, trailing_after_signature}。"""
    out = {"is_pe": False, "truncated": False, "reason": "",
           "cert_end": 0, "trailing_after_signature": 0, "anomalies": []}
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(0x40)
            if len(head) < 0x40 or head[:2] != b"MZ":
                out["reason"] = "没有 MZ 头，不是 PE 文件"
                return out

            e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
            if e_lfanew <= 0 or e_lfanew + 24 > size:
                out["truncated"] = True
                out["reason"] = "PE 头偏移越界（文件可能被截断）"
                return out

            fh.seek(e_lfanew)
            sig = fh.read(4)
            if sig != b"PE\0\0":
                out["reason"] = "缺少 PE 签名，不是有效程序"
                return out

            out["is_pe"] = True

            coff = fh.read(20)          # IMAGE_FILE_HEADER
            opt_size = struct.unpack_from("<H", coff, 16)[0] if len(coff) >= 20 else 0
            nsec = struct.unpack_from("<H", coff, 2)[0] if len(coff) >= 4 else 0
            opt = fh.read(opt_size)
            if len(opt) < 2:
                out["truncated"] = True
                out["reason"] = "可选头缺失（文件被截断）"
                return out

            magic = struct.unpack_from("<H", opt, 0)[0]
            if magic not in (0x10B, 0x20B):
                _anomaly(out, f"未知的可选头魔数 0x{magic:04X}")
            dd = 96 if magic == 0x10B else 112      # PE32 / PE32+
            if len(opt) < dd + 8 * 5:
                out["truncated"] = True
                out["reason"] = "数据目录不完整（文件被截断）"
                return out

            # 加载器会用的字段：SizeOfImage / SectionAlignment
            size_of_image = struct.unpack_from("<I", opt, 56)[0] if len(opt) >= 60 else 0
            sec_align = struct.unpack_from("<I", opt, 32)[0] if len(opt) >= 36 else 0
            if size_of_image == 0:
                _anomaly(out, "SizeOfImage 为 0")

            if nsec == 0:
                _anomaly(out, "节表为空")
            elif nsec > 96:
                _anomaly(out, f"节数量异常（{nsec}）")

            # 节表：原始边界 + 虚拟地址合理性
            sec_base = e_lfanew + 24 + opt_size
            for i in range(min(nsec, 96)):
                off = sec_base + i * 40
                if off + 40 > size:
                    out["truncated"] = True
                    out["reason"] = "节表超出文件末尾"
                    break
                fh.seek(off)
                sec = fh.read(40)
                if len(sec) < 40:
                    out["truncated"] = True
                    out["reason"] = "节表超出文件末尾"
                    break
                vsize, va = struct.unpack_from("<II", sec, 8)
                raw_size, raw_ptr = struct.unpack_from("<II", sec, 16)

                if size_of_image and va >= size_of_image:
                    _anomaly(out, f"第 {i + 1} 个节的 VirtualAddress 超出 SizeOfImage")
                if sec_align > 1 and va % sec_align:
                    _anomaly(out, f"第 {i + 1} 个节的 VirtualAddress 未按 SectionAlignment 对齐")
                if size_of_image and vsize and va + vsize > size_of_image + 0x10000:
                    _anomaly(out, f"第 {i + 1} 个节的虚拟范围超出 SizeOfImage")

                if raw_size == 0:
                    continue
                if raw_ptr + raw_size > size:
                    out["truncated"] = True
                    out["reason"] = f"第 {i + 1} 个节的原始数据超出文件末尾"
                    break

            cert_off, cert_size = struct.unpack_from("<II", opt, dd + 8 * 4)
            if cert_off and cert_size:
                if cert_off + cert_size > size:
                    out["truncated"] = True
                    out["reason"] = "证书表超出文件末尾（文件被截断）"
                else:
                    # 证书表通常位于文件末尾。它之后还有数据，可能是合法 overlay，
                    # 也可能是"签名后追加内容"（CVE-2013-3900 那一类），值得提示。
                    out["cert_end"] = cert_off + cert_size
                    out["trailing_after_signature"] = max(0, size - (cert_off + cert_size))
    except OSError as e:
        out["reason"] = f"无法读取：{e}"
    except struct.error as e:
        out["reason"] = f"PE 结构异常：{e}"
    return out
