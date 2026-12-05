# -*- coding: utf-8 -*-
"""多签名 / 嵌套签名的报告与归因。"""
from __future__ import annotations

import unittest
from pathlib import Path


def _sig(source, depth, ok=True, nested=None):
    return {"source": source, "depth": depth, "signature_ok": ok,
            "subject": f"CN={source}", "thumbprint": source,
            "nested": nested or []}


class TestNestedAttribution(unittest.TestCase):
    def test_cause_mentions_other_signatures(self):
        from certdiag.attrib import DiagInput, diagnose

        d = diagnose(DiagInput(
            status="Valid", hresult=0, signature_count=2,
            signatures=[_sig("primary", 0, nested=[_sig("nested", 1)])]))
        self.assertIn("另有 1 个签名", d.cause)
        self.assertTrue(any("2 个签名" in e for e in d.evidence))

    def test_bad_nested_signature_is_reported_but_does_not_flip(self):
        from certdiag.attrib import DiagInput, diagnose

        d = diagnose(DiagInput(
            status="Valid", hresult=0, signature_count=2,
            signatures=[_sig("primary", 0, nested=[_sig("nested", 1, ok=False)])]))
        self.assertEqual(d.verdict, "valid")
        self.assertTrue(any("1 个签名验签失败" in e for e in d.evidence))


class TestNestedReport(unittest.TestCase):
    def test_flat_signatures_and_markdown(self):
        from certdiag.attrib import diagnose_from_collect
        from certdiag.report import build_report, render_console, render_markdown

        collected = {
            "path": "C:/x/a.exe", "status": "Valid", "hresult": 0,
            "signer_count": 2,
            "signer": {"subject": "CN=primary"},
            "signatures": [_sig("certificate_table", 0, nested=[_sig("nested", 1)])],
            "chain": {"elements": []}, "crl_ocsp_urls": [],
        }
        d = diagnose_from_collect(collected, [])
        rep = build_report(collected, [], d.to_dict(), False)
        self.assertEqual(len(rep["signatures"]), 2)
        self.assertEqual([s["source"] for s in rep["signatures"]], ["certificate_table", "nested"])
        self.assertEqual(rep["signature"]["count"], 2)
        md = render_markdown(rep)
        self.assertIn("多签名 / 嵌套签名", md)
        self.assertIn("| 2 | nested | 1 |", md)
        self.assertIn("多签名：2 个", render_console(rep))


@unittest.skipUnless(__import__("sys").platform.startswith("win"), "仅 Windows")
class TestMultipleCertificateEntries(unittest.TestCase):
    def test_two_certificate_table_entries(self):
        import struct
        import tempfile
        from certdiag.collect import collect

        src = Path(__file__).resolve().parent.parent / "samples" / "signed_ok.exe"
        if not src.is_file():
            self.skipTest("缺少 samples/signed_ok.exe")
        data = bytearray(src.read_bytes())
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        magic = struct.unpack_from("<H", data, pe + 24)[0]
        dd = pe + 24 + (112 if magic == 0x20B else 96) + 4 * 8
        cert_off, cert_size = struct.unpack_from("<II", data, dd)
        if not cert_off or cert_size < 8:
            self.skipTest("样本没有证书表")
        blob = bytes(data[cert_off:cert_off + cert_size])
        # 把第二个 WIN_CERTIFICATE 紧接在第一个后面（不移动原表）
        data[cert_off + cert_size:cert_off + cert_size] = blob
        struct.pack_into("<I", data, dd + 4, cert_size * 2)
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as fh:
            fh.write(data)
            path = fh.name
        try:
            r = collect(path)
            self.assertEqual(r.get("signer_count"), 2)
            sigs = r.get("signatures") or []
            self.assertEqual(len(sigs), 2)
            self.assertTrue(all(s.get("source") == "certificate_table" for s in sigs))
        finally:
            Path(path).unlink(missing_ok=True)
