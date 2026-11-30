# -*- coding: utf-8 -*-
"""全部诊断失败时不能写出 0 条报告文件（会误导自动化消费方）。"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock


class TestNoEmptyOutput(unittest.TestCase):
    def test_all_failed_skips_outputs(self):
        from certdiag.cli import main

        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.exe"
            f.write_bytes(b"MZ" + b"\0" * 0x40)
            out = Path(d) / "r.json"
            with mock.patch("certdiag.cli.diagnose_one", side_effect=RuntimeError("boom")):
                code = main([str(f), "--json", str(out), "--md", str(out) + ".md"])
            self.assertEqual(code, 3)
            self.assertFalse(out.exists())
            self.assertFalse(Path(str(out) + ".md").exists())
