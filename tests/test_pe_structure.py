# -*- coding: utf-8 -*-
"""PE 结构合理性：畸形节表不应被归因成"签名有问题"。"""
from __future__ import annotations

import os
import struct
import tempfile
import unittest
from pathlib import Path

from certdiag.pe import inspect

CMD = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe"


def build_pe(*, magic=0x10B, size_of_image=0x2000, section_va=0x1000) -> bytes:
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    e = 0x40
    struct.pack_into("<I", data, 0x3C, e)
    data[e:e + 4] = b"PE\0\0"
    coff = e + 4
    struct.pack_into("<HHIIIHH", data, coff, 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    opt = coff + 20
    struct.pack_into("<H", data, opt, magic)
    struct.pack_into("<I", data, opt + 16, 0x1000)       # AddressOfEntryPoint
    struct.pack_into("<I", data, opt + 28, 0x400000)     # ImageBase
    struct.pack_into("<I", data, opt + 32, 0x1000)       # SectionAlignment
    struct.pack_into("<I", data, opt + 36, 0x200)        # FileAlignment
    struct.pack_into("<I", data, opt + 56, size_of_image)
    struct.pack_into("<I", data, opt + 60, 0x400)        # SizeOfHeaders
    struct.pack_into("<I", data, opt + 92, 16)           # NumberOfRvaAndSizes
    # 安全目录（第 5 项）留空
    sec = opt + 0xE0
    data[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<I", data, sec + 8, 0x100)         # VirtualSize
    struct.pack_into("<I", data, sec + 12, section_va)   # VirtualAddress
    struct.pack_into("<I", data, sec + 16, 0x200)        # SizeOfRawData
    struct.pack_into("<I", data, sec + 20, 0x200)        # PointerToRawData
    struct.pack_into("<I", data, sec + 36, 0x60000020)   # .text 可执行
    return bytes(data)


class TestPeAnomalies(unittest.TestCase):
    def _inspect(self, data: bytes):
        d = Path(tempfile.mkdtemp())
        f = d / "x.exe"
        f.write_bytes(data)
        try:
            return inspect(str(f))
        finally:
            f.unlink(missing_ok=True)
            d.rmdir()

    def test_valid_layout(self):
        out = self._inspect(build_pe())
        self.assertTrue(out["is_pe"])
        self.assertFalse(out["truncated"])
        self.assertEqual(out["anomalies"], [])

    def test_section_va_beyond_image(self):
        out = self._inspect(build_pe(section_va=0x3000))
        self.assertTrue(out["is_pe"])
        self.assertTrue(any("VirtualAddress" in a for a in out["anomalies"]))

    def test_unknown_magic(self):
        out = self._inspect(build_pe(magic=0x999))
        self.assertTrue(any("魔数" in a for a in out["anomalies"]))

    def test_real_file_is_clean(self):
        if not CMD.exists():
            self.skipTest("需要 Windows 系统文件")
        self.assertEqual(inspect(str(CMD))["anomalies"], [])


class TestAttribution(unittest.TestCase):
    def test_suspect_pe_structure(self):
        from certdiag.attrib import DiagInput, diagnose

        d = diagnose(DiagInput(status="NotTrusted",
                               pe={"is_pe": True,
                                   "anomalies": ["第 1 个节的 VirtualAddress 超出 SizeOfImage"]}))
        self.assertEqual(d.category, "suspect_pe_structure")
        self.assertEqual(d.verdict, "unknown")
        self.assertTrue(any("PE 结构异常" in e for e in d.evidence))

    def test_valid_system_not_overridden(self):
        from certdiag.attrib import DiagInput, diagnose

        d = diagnose(DiagInput(status="Valid", hresult=0,
                               pe={"is_pe": True, "anomalies": ["x"]}))
        self.assertNotEqual(d.category, "suspect_pe_structure")
