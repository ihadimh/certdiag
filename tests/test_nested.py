# -*- coding: utf-8 -*-
"""多签名 / 嵌套签名的报告与归因。"""
from __future__ import annotations

import unittest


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
