# -*- coding: utf-8 -*-
"""基准工具自身的测试：畸形样本能被 PE 检测标出，混淆矩阵计数正确。"""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

from certdiag.pe import inspect

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("benchmark_tool", ROOT / "tools" / "benchmark.py")
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class TestBenchmarkHelpers(unittest.TestCase):
    def _inspect(self, data: bytes):
        d = Path(tempfile.mkdtemp())
        p = d / "x.exe"
        p.write_bytes(data)
        try:
            return inspect(str(p))
        finally:
            p.unlink(missing_ok=True)
            d.rmdir()

    def test_malformed_variants_have_anomalies(self):
        for data in (bench.build_pe(section_va=0x3000),
                     bench.build_pe(section_va=0x1001),
                     bench.build_pe(size_of_image=0),
                     bench.build_pe(magic=0x999),
                     bench.build_pe(nsec=0)):
            info = self._inspect(data)
            self.assertTrue(info["is_pe"])
            self.assertTrue(info["anomalies"], data[:64])

    def test_valid_layout_has_no_anomalies(self):
        self.assertEqual(self._inspect(bench.build_pe())["anomalies"], [])

    def test_matrix(self):
        results = [
            {"expected_verdict": ["valid"], "verdict": "valid"},
            {"expected_verdict": ["unknown"], "verdict": "valid"},
            {"expected_verdict": ["unknown"], "verdict": "unknown"},
        ]
        m = bench.matrix(results)
        self.assertEqual(m["valid"]["valid"], 1)
        self.assertEqual(m["unknown"]["valid"], 1)
        self.assertEqual(m["unknown"]["unknown"], 1)
